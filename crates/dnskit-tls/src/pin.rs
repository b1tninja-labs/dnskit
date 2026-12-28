//! Authenticating a server by the SHA-256 of its public key (RFC 7858 4.2), and by nothing else.

use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::tls::Config;
use tlskit::{Alert, sigverify};
use tlskit_pki::spki;

use crate::client::{LONGEST_WAIT, check_server_name};
use crate::session::Session;

/// A pin: the base64 SHA-256 of a `SubjectPublicKeyInfo`, the text RFC 7469 2.4 and most `DoT` servers publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin(String);

impl Pin {
    /// Read a pin as written: 44 base64 characters ending in `=`. The last of the 43 before it must be canonical, its
    /// two unused low bits clear, as the encoding of a digest always has them.
    ///
    /// # Errors
    ///
    /// A message when the text cannot be the base64 of 32 octets.
    pub fn parse(text: &str) -> Result<Self, String> {
        let body = text.strip_suffix('=').unwrap_or_default();
        let base64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
        // The value of the last character in the base64 alphabet; 43 characters hold 258 bits for 256.
        let canonical = |b: u8| match b {
            b'A'..=b'Z' => (b - b'A') % 4 == 0,
            b'a'..=b'z' => (b - b'a' + 26) % 4 == 0,
            b'0'..=b'9' => (b - b'0' + 52) % 4 == 0,
            // '+' and '/' are 62 and 63.
            _ => false,
        };
        if body.len() == 43
            && body.bytes().all(base64)
            && body.bytes().last().is_some_and(canonical)
        {
            Ok(Self(text.to_owned()))
        } else {
            Err(format!(
                "{text}: a pin is the base64 SHA-256 of a public key"
            ))
        }
    }

    /// The pin of the public key in a DER certificate.
    ///
    /// # Errors
    ///
    /// A message when the certificate cannot be read.
    pub fn of_certificate(der: &[u8]) -> Result<Self, String> {
        let digest = spki::spki_fingerprint_of_certificate(der).map_err(|e| e.to_string())?;
        Ok(Self(spki::pin_text(&digest)))
    }
}

impl Pin {
    /// Connect to `server`, let it prove that it holds the key it shows, and return the pin of that key. This
    /// trusts the first key seen: a person at a command line can print it, compare it with what the operator
    /// publishes and give it to the clients, but a program that pins what it observes protects only against a
    /// change after that. `server_name` is sent as SNI.
    ///
    /// # Errors
    ///
    /// A message when `server_name` is neither a host name nor an address (a `name:port`, say), when no connection is
    /// made in `timeout` (a day at most), or when the server shows no usable certificate or fails to sign.
    pub fn observe(
        server: SocketAddr,
        server_name: Option<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        check_server_name(server_name.as_deref())?;
        let mut config = Config::builder();
        config.server_name = server_name;
        let config = config
            .build()
            .map_err(|e| format!("the TLS configuration: {e:?}"))?;
        let end = Instant::now() + timeout.min(LONGEST_WAIT);
        let session = Session::connect(server, config, Pinned::observing(), end).map_err(
            |(error, refusal)| refusal.map_or_else(|| format!("{error:?}"), |r| r.to_string()),
        )?;
        session
            .seen_pin()
            .ok_or_else(|| "the server showed no key".into())
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a server was turned away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Its certificate is missing or cannot be read, or its key is of a kind that cannot be checked (RSA, P-256 and
    /// P-384 can).
    Certificate,
    /// Its public key has this pin, which is not one of those given.
    PinMismatch(Pin),
    /// The key is pinned, but the handshake signature does not verify, so the peer has not shown that it holds the
    /// private key, or it is of a scheme that the key's type does not allow.
    Signature,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate => f.write_str("the server's certificate cannot be used"),
            Self::PinMismatch(pin) => {
                write!(f, "the server's key has pin {pin}, which was not given")
            }
            Self::Signature => {
                f.write_str("the server showed the pinned key but did not prove it holds it")
            }
        }
    }
}

/// The trust decision: the leaf's key is pinned and the handshake is signed with it. Names, issuers and dates are
/// not looked at, which is what a pin means.
pub(crate) struct Pinned {
    pins: Vec<Pin>,
    /// Take any key that signs the handshake, and remember its pin: for [`Pin::observe`] only.
    observing: bool,
    /// The pin of the last key shown.
    pub(crate) seen: Option<Pin>,
    pub(crate) refusal: Option<Refusal>,
}

impl Pinned {
    pub(crate) fn new(pins: Vec<Pin>) -> Self {
        Self {
            pins,
            observing: false,
            seen: None,
            refusal: None,
        }
    }

    pub(crate) fn observing() -> Self {
        Self {
            observing: true,
            ..Self::new(Vec::new())
        }
    }

    fn check(&mut self, auth: &ServerAuth<'_>) -> Result<(), (Refusal, Alert)> {
        let unusable = (Refusal::Certificate, Alert::BadCertificate);
        let leaf = auth.certificates.first().ok_or(unusable.clone())?;
        let pin = Pin::of_certificate(leaf).map_err(|_| unusable.clone())?;
        if !self.observing && !self.pins.contains(&pin) {
            return Err((Refusal::PinMismatch(pin), Alert::BadCertificate));
        }
        self.seen = Some(pin);
        let key = spki::public_key_of_certificate(leaf).map_err(|_| unusable)?;
        // RFC 9846 4.3.3: the key must be of the type the scheme needs. `sigverify` is given the bare RSA numbers and
        // cannot tell an `rsaEncryption` key from an `id-RSASSA-PSS` one, so that is asked here.
        if !key.admits_scheme(auth.scheme) {
            return Err((Refusal::Signature, Alert::IllegalParameter));
        }
        sigverify::verify(
            auth.scheme,
            &key.material(),
            auth.signed_content,
            auth.signature,
            auth.version,
        )
        .map_err(|_| (Refusal::Signature, Alert::DecryptError))
    }
}

impl Authenticator for Pinned {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        match self.check(auth) {
            Ok(()) => Verdict::Accept,
            Err((refusal, alert)) => {
                self.refusal = Some(refusal);
                Verdict::Reject(alert)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tlskit::auth::ProtocolVersion;
    use tlskit::auth::SignatureScheme;

    use super::*;

    /// An `id-RSASSA-PSS` certificate, and its key's signature (SHA-256, salt of 32) over `CONTENT`.
    const CERTIFICATE: &[u8] = include_bytes!("../tests/data/rsa-pss.der");
    const SIGNATURE: &[u8] = include_bytes!("../tests/data/rsa-pss.sig");
    const CONTENT: &[u8] = b"the signed content of a pin test";

    fn check(scheme: u16) -> Result<(), (Refusal, Alert)> {
        Pinned::new(vec![Pin::of_certificate(CERTIFICATE).unwrap()]).check(&ServerAuth {
            version: ProtocolVersion::Tls13,
            server_name: None,
            certificates: vec![CERTIFICATE],
            scheme: SignatureScheme(scheme),
            signed_content: CONTENT,
            signature: SIGNATURE,
        })
    }

    /// RFC 9846 4.3.3: an `id-RSASSA-PSS` key signs with `rsa_pss_pss_*`, never with `rsa_pss_rsae_*`.
    #[test]
    fn a_pss_key_is_not_taken_under_an_rsae_scheme() {
        assert_eq!(check(0x0809), Ok(()));
        assert_eq!(
            check(0x0804),
            Err((Refusal::Signature, Alert::IllegalParameter))
        );
    }
}
