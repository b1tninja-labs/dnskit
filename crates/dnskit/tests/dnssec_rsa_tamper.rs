//! RSA signatures made here and then broken, through `verify_rrset`: the vectors elsewhere only show that what the
//! world signed verifies, so a verifier that accepted everything would pass them. The signer is
//! `cryptokit::rsa::RsaPrivateKey` over throwaway keys below (generated for these tests, used nowhere else).

#![cfg(feature = "dnssec")]
#[path = "dnssec_common/mod.rs"]
mod common;

use std::net::Ipv4Addr;

use common::{dnskey_record, name, record, rrsig_record};
use cryptokit::rsa::{HashAlg, RsaPrivateKey};
use cryptokit::sha2;
use dnskit::dnssec::{Dnskey, Policy, Rrsig, SignatureProblem, signed_data, verify_rrset};
use dnskit::wire::{Rdata, Record, Type};

// Throwaway keys, e = 65537: N and D in hex, big-endian.
const N512: &str = "c83f22b1c33c55c0b324e00d602a2a7cc18018451c323cae11fa3727a12870558f494289af69d53d282c5b79b08ed523b860d2eeea7038c7c82b5c3e982f8661";
const D512: &str = "a0c517ccd2abf9493a4b2bdb714ec947da6f468d0e0343769a1662fbdd46c35071372f0d8894dbfa40d17a2991b37c9cd754be4769fdcfdf2303e303390ff001";
const N1024: &str = "d40679aa174893e21a8507781ede69c0fb50bef6e17b488dad664bc950b3a1a1b7331324dddcdb81e3b584b6412e7c30e193932d49c97e43a7e8899dfff9cd63fd9830eb6d16563926bf9732fd29205109d6d33a24d6c9243f9ab37f745fcb3ab8257d29d941ec288f87d878145fa9eea4e0057bda6fcae98d3aec9bc5a707e3";
const D1024: &str = "74af1797cef6874440ba03514d13b3f99b956572f2c66938673c4beaffb9cbf2f6a26a1fb8e5c9fbe2b84bd00d712ab1b0030a553b2d638a92467c2df2e8a3ea29e2e55e7f22c305b0671deaa5b63bea66f31d696260a8a3ed11206622faeca23ccca2511673dc991a724cc56ba3746605d2bf394b13b374c6d34b670717ae19";
const N2048: &str = "b77c59e8204577a9576f21fd59aff5cabdf8b3b365661f0762f6c7a234d8a6fedcb1ebe2c8dcd33fc9ca7613f3851701af3e3aceeaa96a43f9dc702fa3d10ff778f24c748461634a56754fa19f6f6a3a0d7d7cce5a6763ae090a8fd9ae0f17e7e242cbb62c185de79d7de3cf6e0a8e74b4cb281e88bf4b765f39edfec1d6432e89f775eecba022823523329da473d32fca9fe1795e45e3df6c8101aae81fad0a32cc6a22ac5db2e9be203550af526d7413007f904280dee7d14872d6c12e74c76de071ced90a2d8d4350dbdf9be5a3b44d40303ad6a22594e19e494e4f5c63c1ac241def75cb55f2f5917459635061ebc5f4267ce0b098568633970dde8ece27";
const D2048: &str = "4bcb525850fc6131d2ac559e122e5d9a225f59dc0146ee0a5f1711e02f744f877823070de76b50d848c31983a45495ec5c37989360dc1ac979ad55aa58414417361ee0f640b8fa0afb2bfa7909233cfe3e145839e59e4fced46d487ee327d8f830bee6e799cf76faf653ca87252db72afe83ed4eafae55bdd0185df79e9aa3a5229f61b33fc6b4f5ade48eafc6e1dcab119ac023a848e0d593f1c410576ea466453f85b48f758344798d3d21b22afcb73b27311fcd870631a1ea73f8865af643751a54bf8f07d5a32f1f51de57165f4cf3a880482a32b9fbe425604b482bfdb9390f551bac92065b480fecb3f924d9624758dd0893f736ec90dc9c6d42d77e1";

fn unhex(s: &str) -> Vec<u8> {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct RsaSigner {
    sk: RsaPrivateKey,
    dnskey: Dnskey,
}

fn signer(n: &str, d: &str) -> RsaSigner {
    let (n, d, e) = (unhex(n), unhex(d), vec![1u8, 0, 1]);
    let sk = RsaPrivateKey::from_be_bytes(&n, &e, &d).expect("key");
    let mut public_key = vec![3u8, 1, 0, 1];
    public_key.extend_from_slice(&n);
    RsaSigner {
        sk,
        dnskey: Dnskey {
            flags: 257,
            protocol: 3,
            algorithm: 8,
            public_key,
        },
    }
}

const T0: u32 = 1_797_691_800;

fn rrset() -> Vec<Record> {
    vec![record(
        "www.ex",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    )]
}

fn sign(s: &RsaSigner, alg: u8, set: &[Record]) -> Rrsig {
    let mut sig = Rrsig {
        type_covered: Type::A,
        algorithm: alg,
        labels: 2,
        original_ttl: 3600,
        expiration: T0 + 1000,
        inception: T0 - 1000,
        key_tag: {
            let mut k = s.dnskey.clone();
            k.algorithm = alg;
            k.key_tag()
        },
        signer: name("ex"),
        signature: Vec::new(),
    };
    let data = signed_data(&sig, set).unwrap();
    let (h, digest) = if alg == 10 {
        (HashAlg::Sha512, sha2::sha512(&data).to_vec())
    } else {
        (HashAlg::Sha256, sha2::sha256(&data).to_vec())
    };
    sig.signature = s.sk.sign_pkcs1_v15(h, &digest).expect("sign");
    sig
}

fn run(
    s: &RsaSigner,
    alg: u8,
    set: &[Record],
    sig: &Rrsig,
    p: &Policy,
) -> Result<(), Vec<SignatureProblem>> {
    let mut k = s.dnskey.clone();
    k.algorithm = alg;
    let keys = [dnskey_record("ex", 3600, &k)];
    verify_rrset(
        set,
        &[rrsig_record("www.ex", 3600, sig)],
        &keys,
        u64::from(T0),
        p,
    )
    .map(|_| ())
    .map_err(|e| e.problems().into_iter().cloned().collect())
}

#[test]
fn rsa_sign_and_tamper_1024_2048() {
    for (n, d) in [(N1024, D1024), (N2048, D2048)] {
        let s = signer(n, d);
        let set = rrset();
        let sig = sign(&s, 8, &set);
        assert_eq!(
            run(&s, 8, &set, &sig, &Policy::default()),
            Ok(()),
            "untouched"
        );
        // flipped bits
        for byte in [0, 5, sig.signature.len() - 1] {
            let mut bad = sig.clone();
            bad.signature[byte] ^= 1;
            assert_eq!(
                run(&s, 8, &set, &bad, &Policy::default()),
                Err(vec![SignatureProblem::BadSignature]),
                "bit {byte}"
            );
        }
        // truncated / extended signature
        let mut short = sig.clone();
        short.signature.pop();
        assert_eq!(
            run(&s, 8, &set, &short, &Policy::default()),
            Err(vec![SignatureProblem::BadSignature])
        );
        let mut long = sig.clone();
        long.signature.push(0);
        assert_eq!(
            run(&s, 8, &set, &long, &Policy::default()),
            Err(vec![SignatureProblem::BadSignature])
        );
        // changed rdata
        let other = vec![record(
            "www.ex",
            3600,
            Rdata::A(Ipv4Addr::new(192, 0, 2, 2)),
        )];
        assert_eq!(
            run(&s, 8, &other, &sig, &Policy::default()),
            Err(vec![SignatureProblem::BadSignature])
        );
        // changed original TTL / labels / signer-time fields (all signed)
        for f in [
            |s: &mut Rrsig| s.original_ttl += 1,
            |s: &mut Rrsig| s.labels = 1,
            |s: &mut Rrsig| s.expiration += 1,
            |s: &mut Rrsig| s.inception += 1,
        ] {
            let mut bad = sig.clone();
            f(&mut bad);
            assert_eq!(
                run(&s, 8, &set, &bad, &Policy::default()),
                Err(vec![SignatureProblem::BadSignature])
            );
        }
        // a signature under another hash algorithm number is refused
        assert!(run(&s, 10, &set, &sig, &Policy::default()).is_err());
    }
}

#[test]
fn rsa_sha512_with_a_1024_bit_key_verifies_and_a_flipped_bit_does_not() {
    let s = signer(N1024, D1024);
    let set = rrset();
    let sig = sign(&s, 10, &set);
    assert_eq!(run(&s, 10, &set, &sig, &Policy::default()), Ok(()));
    let mut bad = sig.clone();
    bad.signature[3] ^= 0x10;
    assert_eq!(
        run(&s, 10, &set, &bad, &Policy::default()),
        Err(vec![SignatureProblem::BadSignature])
    );
}

#[test]
fn min_rsa_bits_is_a_floor_on_the_modulus_and_tampering_is_caught_below_it() {
    // A 512-bit RSA/SHA-256 key is allowed by RFC 5702 2.1 and refused by the default floor of 1024 bits; a caller
    // that validates such a zone lowers `limits.min_rsa_bits`. (A 512-bit key cannot sign with RSASHA512: the padded
    // digest does not fit.)
    let s512 = signer(N512, D512);
    let s1024 = signer(N1024, D1024);
    let set = rrset();
    let (sig512, sig1024) = (sign(&s512, 8, &set), sign(&s1024, 8, &set));
    let mut p = Policy::default();
    assert_eq!(p.limits.min_rsa_bits, 1024);
    assert_eq!(
        run(&s512, 8, &set, &sig512, &p),
        Err(vec![SignatureProblem::KeyOutOfLimits])
    );
    assert_eq!(run(&s1024, 8, &set, &sig1024, &p), Ok(()));
    p.limits.min_rsa_bits = 512;
    assert_eq!(run(&s512, 8, &set, &sig512, &p), Ok(()));
    let mut bad = sig512.clone();
    bad.signature[0] ^= 1;
    assert_eq!(
        run(&s512, 8, &set, &bad, &p),
        Err(vec![SignatureProblem::BadSignature])
    );
    // The floor is inclusive.
    p.limits.min_rsa_bits = 1024;
    assert_eq!(run(&s1024, 8, &set, &sig1024, &p), Ok(()));
    p.limits.min_rsa_bits = 1025;
    assert_eq!(
        run(&s1024, 8, &set, &sig1024, &p),
        Err(vec![SignatureProblem::KeyOutOfLimits])
    );
}
