//! DNS over HTTPS carrying the validator's queries, for the `validate` example and the live interoperability test.
//!
//! The validator hands out whole messages (`ValStep::Send`) and wants whole messages back, which is what
//! `dnskit_tls::DohClient::exchange` carries: one POST per query with ID 0 (RFC 8484 section 4.1), the reply with the
//! query's ID put back. This module only reads the URL, keeps the tape of messages for the live test and, with no pin
//! given, trusts the first key seen (`Pin::observe`): the pin is kept in [`Doh::seen_pin`] for the caller to print.
#![allow(
    dead_code,
    missing_docs,
    reason = "each user of this module takes a part of it"
)]

use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

use dnskit::client::stub::Policy;
use dnskit::dnssec::{ValStep, Validated, Validation, ValidationError, Validator};
use dnskit_tls::{DohClient, Pin};

/// A DNS over HTTPS server and the connection kept to it.
pub struct Doh {
    client: DohClient,
    seen: Pin,
    /// What the last failed exchange reported.
    pub last_error: Option<String>,
    /// Every query and the reply it was given, when [`Doh::record`] is set: the wire data of a finding.
    pub tape: Vec<(Vec<u8>, Vec<u8>)>,
    /// Keep the messages of every exchange in [`Doh::tape`].
    pub record: bool,
    /// The largest `Age` (RFC 8484 5.1) of any reply taken so far, in seconds.
    pub max_age: u32,
}

/// The seconds a result may be kept when the replies it rests on had been held `age` seconds by HTTP caches: the
/// validator's `ttl_cap` less that age (RFC 8484 5.1: "MUST account for the Age"). The validator does not know it.
pub fn retention(ttl_cap: u32, age: u32) -> u32 {
    ttl_cap.saturating_sub(age)
}

impl Doh {
    /// `https://HOST[:PORT][/PATH]`. A `HOST` that is an address is connected to as it is and sends no SNI; a name
    /// is resolved by the system and sent as SNI. `pins` are base64 SHA-256 pins of the server's public key; with
    /// none the first key seen is trusted.
    ///
    /// # Errors
    ///
    /// A message when the URL cannot be used or the server cannot be reached.
    pub fn from_url(url: &str, pins: &[String]) -> Result<Self, String> {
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
        let seen = Pin::observe(server, sni.clone(), Duration::from_secs(10))?;
        let pins = if pins.is_empty() {
            vec![seen.clone()]
        } else {
            let pins: Result<Vec<_>, _> = pins.iter().map(|p| Pin::parse(p)).collect();
            pins?
        };
        // The validator pads its queries by its stub's policy; this one only carries them.
        let client = DohClient::new(server, sni, path, pins, Policy::default())
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            seen,
            last_error: None,
            tape: Vec::new(),
            record: false,
            max_age: 0,
        })
    }

    /// How long `ttl_cap` of a result may be kept, given the ages of the replies taken so far.
    pub fn keep_for(&self, ttl_cap: u32) -> u32 {
        retention(ttl_cap, self.max_age)
    }

    /// The pin of the server's key as last seen.
    pub fn seen_pin(&self) -> String {
        self.seen.to_string()
    }

    /// How many TLS connections were opened for the queries.
    pub fn connections(&self) -> u32 {
        self.client.connections()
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
        let reply = self
            .client
            .exchange(message, timeout)
            .map_err(|e| e.to_string())?;
        self.max_age = self.max_age.max(reply.age);
        if self.record {
            self.tape.push((message.to_vec(), reply.message.clone()));
        }
        if take(&reply.message) {
            Ok(())
        } else {
            Err("the reply was not accepted as the answer".into())
        }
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

#[cfg(test)]
mod tests {
    use super::retention;

    #[test]
    fn the_age_of_a_reply_is_taken_off_how_long_a_result_is_kept() {
        assert_eq!(retention(3600, 250), 3350);
        assert_eq!(retention(3600, 0), 3600);
        // More age than life left: nothing to keep, and no wrap.
        assert_eq!(retention(100, 250), 0);
    }
}
