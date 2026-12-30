//! The one place `cryptokit` is used. No type of it leaves this module.
//!
//! Key and signature formats: RSA keys are RFC 3110 2 (exponent length, exponent, modulus) and signatures PKCS #1 v1.5
//! padded to the modulus length (RFC 5702 3, RFC 3110 verified erratum 2811); ECDSA keys are the bare `X | Y` and
//! signatures `r | s` of RFC 6605 4; Edwards-curve keys and signatures are the plain RFC 8032 strings of RFC 8080 3 and 4.

use cryptokit::ecdsa;
use cryptokit::rsa::{HashAlg, RsaPublicKey};
use cryptokit::{ed448, ed25519, p256, p384, sha1, sha2};

use crate::dnssec::algorithm::Algorithm;
use crate::dnssec::policy::Limits;

/// Why a signature check did not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CryptoError {
    /// The public key is not valid for its algorithm.
    BadKey,
    /// The RSA key is outside the size limits of the policy.
    KeyLimit,
    /// The signature is not valid for the data under the key.
    BadSignature,
}

/// The bits of a big-endian integer without leading zero octets.
fn bits(be: &[u8]) -> usize {
    be.first()
        .map_or(0, |&b| be.len() * 8 - b.leading_zeros() as usize)
}

/// `(exponent, modulus)` of an RFC 3110 2 key. Leading zero octets are prohibited in both there.
fn split_rsa(key: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = key.split_first()?;
    let (len, rest) = if first == 0 {
        let (len, rest) = rest.split_first_chunk::<2>()?;
        (usize::from(u16::from_be_bytes(*len)), rest)
    } else {
        (usize::from(first), rest)
    };
    let (exponent, modulus) = rest.split_at_checked(len)?;
    let clean = |n: &[u8]| n.first().is_some_and(|&b| b != 0);
    (clean(exponent) && clean(modulus)).then_some((exponent, modulus))
}

fn rsa(
    alg: Algorithm,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
    limits: &Limits,
) -> Result<(), CryptoError> {
    let (exponent, modulus) = split_rsa(key).ok_or(CryptoError::BadKey)?;
    // RFC 5702 2.2: an RSASHA512 key is at least 1024 bits, where the other RSA keys may be 512.
    let floor = if alg == Algorithm::RsaSha512 {
        limits.min_rsa_bits.max(1024)
    } else {
        limits.min_rsa_bits
    };
    if bits(modulus) < floor
        || bits(modulus) > limits.max_rsa_bits
        || bits(exponent) > limits.max_rsa_exponent_bits
    {
        return Err(CryptoError::KeyLimit);
    }
    let key = RsaPublicKey::from_be_bytes(modulus, exponent).map_err(|_| CryptoError::BadKey)?;
    let (hash, digest) = match alg {
        Algorithm::RsaSha1 | Algorithm::RsaSha1Nsec3Sha1 => {
            (HashAlg::Sha1, sha1::sha1(data).to_vec())
        }
        Algorithm::RsaSha256 => (HashAlg::Sha256, sha2::sha256(data).to_vec()),
        _ => (HashAlg::Sha512, sha2::sha512(data).to_vec()),
    };
    key.verify_pkcs1_v15(hash, &digest, sig)
        .map_err(|_| CryptoError::BadSignature)
}

/// Check that `sig` is a signature of `data` under the DNSKEY public key `key` of algorithm `alg`.
pub(crate) fn verify(
    alg: Algorithm,
    key: &[u8],
    data: &[u8],
    sig: &[u8],
    limits: &Limits,
) -> Result<(), CryptoError> {
    match alg {
        Algorithm::RsaSha1
        | Algorithm::RsaSha1Nsec3Sha1
        | Algorithm::RsaSha256
        | Algorithm::RsaSha512 => rsa(alg, key, data, sig, limits),
        Algorithm::EcdsaP256Sha256 => {
            let key = p256::PublicKey::from_xy(key).map_err(|_| CryptoError::BadKey)?;
            ecdsa::p256::verify(&key, &sha2::sha256(data), sig)
                .map_err(|_| CryptoError::BadSignature)
        }
        Algorithm::EcdsaP384Sha384 => {
            let key = p384::PublicKey::from_xy(key).map_err(|_| CryptoError::BadKey)?;
            ecdsa::p384::verify(&key, &sha2::sha384(data), sig)
                .map_err(|_| CryptoError::BadSignature)
        }
        Algorithm::Ed25519 => {
            let key = <&[u8; 32]>::try_from(key).map_err(|_| CryptoError::BadKey)?;
            let sig = <&[u8; 64]>::try_from(sig).map_err(|_| CryptoError::BadSignature)?;
            ed25519::verify(key, data, sig).map_err(|_| CryptoError::BadSignature)
        }
        Algorithm::Ed448 => {
            let key = <&[u8; 57]>::try_from(key).map_err(|_| CryptoError::BadKey)?;
            let sig = <&[u8; 114]>::try_from(sig).map_err(|_| CryptoError::BadSignature)?;
            ed448::verify(key, data, sig).map_err(|_| CryptoError::BadSignature)
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::wire::{Class, Name, Rdata, Record, Ttl, Type};

    use super::*;
    use crate::dnssec::canonical::canonical_rrset;
    use crate::dnssec::records::Rrsig;

    fn b64(s: &str) -> Vec<u8> {
        let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
        for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                _ => 63,
            };
            acc = (acc << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((acc >> bits) & 0xff).expect("byte"));
            }
        }
        out
    }

    /// RFC 8080 6 as printed, before erratum 4935. The generator wrote the RRSIG with a Labels of 3 for
    /// `example.com.` and signed that; the erratum regenerates the signatures with 2. Only the three signatures
    /// the erratum text in the corpus does not carry are tested this way (the fourth, Ed25519 key 3613, is verified
    /// through the public API with the corrected signature).
    fn rfc_8080_original(
        alg: Algorithm,
        key_b64: &str,
        tag: u16,
        sig_b64: &str,
    ) -> Result<(), CryptoError> {
        let mx = Record {
            name: Name::from_dotted("example.com").expect("name"),
            class: Class::IN,
            ttl: Ttl::from_wire(3600),
            rdata: Rdata::Mx {
                preference: 10,
                exchange: Name::from_dotted("mail.example.com").expect("name"),
            },
        };
        let rrsig = Rrsig {
            type_covered: Type::MX,
            algorithm: alg.number(),
            labels: 2,
            original_ttl: 3600,
            expiration: 1_440_021_600,
            inception: 1_438_207_200,
            key_tag: tag,
            signer: Name::from_dotted("example.com").expect("name"),
            signature: vec![],
        };
        let mut data = canonical_rrset(&[mx])
            .expect("rrset")
            .signed_data(&rrsig)
            .expect("data");
        assert_eq!(data[3], 2, "the Labels octet");
        data[3] = 3;
        verify(alg, &b64(key_b64), &data, &b64(sig_b64), &Limits::default())
    }

    #[test]
    fn rfc_8080_6_as_printed_signs_a_labels_field_of_three() {
        let cases = [
            (
                Algorithm::Ed25519,
                "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=",
                3613,
                "Edk+IB9KNNWg0HAjm7FazXyrd5m3Rk8zNZbvNpAcM+eysqcUOMIjWoevFkjH5GaMWeG96GUVZu6ECKOQmemHDg==",
            ),
            (
                Algorithm::Ed25519,
                "zPnZ/QwEe7S8C5SPz2OfS5RR40ATk2/rYnE9xHIEijs=",
                35217,
                "5LL2obmzdqjWI+Xto5eP5adXt/T5tMhasWvwcyW4L3SzfcRawOle9bodhC+oip9ayUGjY9T/rL4rN3bOuESGDA==",
            ),
            (
                Algorithm::Ed448,
                "3kgROaDjrh0H2iuixWBrc8g2EpBBLCdGzHmn+G2MpTPhpj/OiBVHHSfPodx1FYYUcJKm1MDpJtIA",
                9713,
                "Nmc0rgGKpr3GKYXcB1JmqqS4NYwhmechvJTqVzt3jR+Qy/lSLFoIk1L+9e39GPL+5tVzDPN3f9kAwiu8KCuPPjtl227ayaCZtRKZuJax7n9NuYlZJIusX0SOIOKBGzG+yWYtz1/jjbzl5GGkWvREUCUA",
            ),
            (
                Algorithm::Ed448,
                "kkreGWoccSDmUBGAe7+zsbG6ZAFQp+syPmYUurBRQc3tDjeMCJcVMRDmgcNLp5HlHAMy12VoISsA",
                38353,
                "+JjANio/LIzp7osmMYE5XD3H/YES8kXs5Vb9H8MjPS8OAGZMD37+LsCIcjg5ivt0d4Om/UaqETEAsJjaYe56CEQP5lhRWuD2ivBqE0zfwJTyp4WqvpULbpvaukswvv/WNEFxzEYQEIm9+xDlXj4pMAMA",
            ),
        ];
        for (alg, key, tag, sig) in cases {
            assert_eq!(
                rfc_8080_original(alg, key, tag, sig),
                Ok(()),
                "key tag {tag}"
            );
            // The same signature over the corrected Labels is not valid: the test above is about those bytes.
            let mut flipped = b64(sig);
            flipped[0] ^= 1;
            let again = {
                let mut v = Ok(());
                if let Err(e) = rfc_8080_original(alg, key, tag, &b64_back(&flipped)) {
                    v = Err(e);
                }
                v
            };
            assert_eq!(
                again,
                Err(CryptoError::BadSignature),
                "key tag {tag} tampered"
            );
        }
    }

    /// An RFC 3110 key with an exponent of `e` and a modulus of `bytes` octets of `0xc1` (odd, top bit set), which is
    /// a well-formed key that no signature fits.
    fn rsa_key(e: &[u8], bytes: usize) -> Vec<u8> {
        let mut k = if e.len() < 256 {
            vec![u8::try_from(e.len()).expect("short")]
        } else {
            let mut v = vec![0];
            v.extend_from_slice(&u16::try_from(e.len()).expect("len").to_be_bytes());
            v
        };
        k.extend_from_slice(e);
        k.extend(std::iter::repeat_n(0xc1, bytes));
        k
    }

    /// The limits of RFC 5702 2.1 (512-bit moduli allowed): the default policy refuses keys under 1024 bits.
    fn relaxed() -> Limits {
        Limits {
            min_rsa_bits: 512,
            ..Limits::default()
        }
    }

    fn rsa_verdict(alg: Algorithm, key: &[u8]) -> Result<(), CryptoError> {
        let sig = vec![0x55; 64];
        verify(alg, key, b"data", &sig, &relaxed())
    }

    #[test]
    fn the_default_policy_refuses_rsa_keys_under_1024_bits() {
        let f4 = [1, 0, 1];
        let sig = vec![0x55; 64];
        let go = |bytes: usize, limits: &Limits| {
            verify(
                Algorithm::RsaSha256,
                &rsa_key(&f4, bytes),
                b"data",
                &sig,
                limits,
            )
        };
        // 96 octets is a 768-bit modulus and 64 octets a 512-bit one: refused by default, allowed once lowered to the
        // 512 bits that RFC 5702 2.1 permits; 128 octets (1024 bits) is accepted by both.
        assert_eq!(go(96, &Limits::default()), Err(CryptoError::KeyLimit));
        assert_eq!(go(64, &Limits::default()), Err(CryptoError::KeyLimit));
        assert_eq!(go(96, &relaxed()), Err(CryptoError::BadSignature));
        assert_eq!(go(64, &relaxed()), Err(CryptoError::BadSignature));
        assert_eq!(go(128, &Limits::default()), Err(CryptoError::BadSignature));
    }

    #[test]
    fn rsa_key_format_and_size_limits() {
        let f4 = [1, 0, 1];
        let sha256 = Algorithm::RsaSha256;
        // A well-formed key within the limits gets as far as the signature.
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&f4, 128)),
            Err(CryptoError::BadSignature)
        );
        // Modulus size: 4096 bits is the most, 4097 is over, 511 is under.
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&f4, 512)),
            Err(CryptoError::BadSignature)
        );
        let mut over = rsa_key(&f4, 513);
        over[4] = 0x01;
        assert_eq!(rsa_verdict(sha256, &over), Err(CryptoError::KeyLimit));
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&f4, 513)),
            Err(CryptoError::KeyLimit)
        );
        let mut under = rsa_key(&f4, 64);
        under[4] = 0x7f;
        assert_eq!(rsa_verdict(sha256, &under), Err(CryptoError::KeyLimit));
        // RSASHA512 keys are at least 1024 bits (RFC 5702 2.2); the other RSA algorithms 512.
        assert_eq!(
            rsa_verdict(Algorithm::RsaSha512, &rsa_key(&f4, 127)),
            Err(CryptoError::KeyLimit)
        );
        assert_eq!(
            rsa_verdict(Algorithm::RsaSha512, &rsa_key(&f4, 128)),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            rsa_verdict(Algorithm::RsaSha1, &rsa_key(&f4, 96)),
            Err(CryptoError::BadSignature)
        );
        // Exponent size: 32 bits is the most by default.
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&[0x80, 0, 0, 1], 128)),
            Err(CryptoError::BadSignature)
        );
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&[1, 0, 0, 0, 1], 128)),
            Err(CryptoError::KeyLimit)
        );
        // The three-octet exponent length of RFC 3110 2 reads the same way (here an exponent too long to be short).
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&[1; 300], 128)),
            Err(CryptoError::KeyLimit)
        );
        // Leading zero octets are prohibited in the exponent and the modulus (RFC 3110 2).
        assert_eq!(
            rsa_verdict(sha256, &rsa_key(&[0, 1, 0, 1], 128)),
            Err(CryptoError::BadKey)
        );
        let mut zero_modulus = rsa_key(&f4, 128);
        zero_modulus[4] = 0;
        assert_eq!(rsa_verdict(sha256, &zero_modulus), Err(CryptoError::BadKey));
        // Cut short: no exponent length, an exponent longer than the key, no modulus, an empty exponent, an even
        // modulus (cryptokit refuses it).
        assert_eq!(rsa_verdict(sha256, &[]), Err(CryptoError::BadKey));
        assert_eq!(rsa_verdict(sha256, &[5, 1, 2]), Err(CryptoError::BadKey));
        assert_eq!(rsa_verdict(sha256, &[3, 1, 0, 1]), Err(CryptoError::BadKey));
        assert_eq!(
            rsa_verdict(sha256, &[0, 0, 0, 0xc1, 0xc1, 0xc1]),
            Err(CryptoError::BadKey)
        );
        let mut even = rsa_key(&f4, 128);
        *even.last_mut().expect("octet") = 0xc0;
        assert_eq!(rsa_verdict(sha256, &even), Err(CryptoError::BadKey));
        // The limits are the policy's.
        let mut limits = Limits {
            max_rsa_bits: 1024,
            ..Limits::default()
        };
        let sig = vec![0x55; 256];
        assert_eq!(
            verify(sha256, &rsa_key(&f4, 256), b"data", &sig, &limits),
            Err(CryptoError::KeyLimit)
        );
        limits.max_rsa_bits = 2048;
        assert_eq!(
            verify(sha256, &rsa_key(&f4, 256), b"data", &sig, &limits),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn the_other_algorithms_refuse_keys_and_signatures_of_the_wrong_size() {
        for (alg, key_len, sig_len) in [
            (Algorithm::EcdsaP256Sha256, 64, 64),
            (Algorithm::EcdsaP384Sha384, 96, 96),
            (Algorithm::Ed25519, 32, 64),
            (Algorithm::Ed448, 57, 114),
        ] {
            let limits = Limits::default();
            let ok_key = vec![0x42; key_len];
            // Whatever those octets are, a key of another length is a bad key, and a signature of another length is
            // a bad signature.
            assert_eq!(
                verify(alg, &ok_key[1..], b"x", &vec![0; sig_len], &limits),
                Err(CryptoError::BadKey)
            );
            let mut long = ok_key.clone();
            long.push(0);
            assert_eq!(
                verify(alg, &long, b"x", &vec![0; sig_len], &limits),
                Err(CryptoError::BadKey)
            );
        }
        // An Ed25519 key of the right length that decodes, with a signature of the wrong one.
        let key = b64("l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=");
        assert_eq!(
            verify(Algorithm::Ed25519, &key, b"x", &[0; 63], &Limits::default()),
            Err(CryptoError::BadSignature)
        );
    }

    /// Standard base64 of `bytes`, to put a tampered signature back through [`rfc_8080_original`].
    fn b64_back(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |a, (i, &b)| a | (u32::from(b) << (16 - 8 * i)));
            for i in 0..=chunk.len() {
                out.push(char::from(
                    T[usize::try_from((n >> (18 - 6 * i)) & 63).expect("index")],
                ));
            }
        }
        out
    }
}
