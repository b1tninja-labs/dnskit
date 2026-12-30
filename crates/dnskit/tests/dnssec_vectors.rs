//! Signatures of the RFC test vectors, verified through the public API.
//!
//! The data is typed in from the RFCs as read with the `primarysource` tools: RFC 4035 appendix A (algorithm 5, SHA-1,
//! signatures valid from 2004-04-09 to 2004-05-09), RFC 5702 6, RFC 6605 6 and RFC 8080 6 with verified erratum 4935.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use std::net::Ipv4Addr;

use common::net::{Net, secs, validator_with};
use common::{
    RFC4035_KSK, RFC4035_ZSK, RFC5702_SHA256_KEY, RFC5702_SHA512_KEY, RFC6605_P256_KEY,
    RFC6605_P384_KEY, RFC8080_ED25519_1, dnskey, dnskey_record, name, record, rrsig, rrsig_record,
    unix, unknown,
};
use dnskit::client::stub::{Policy as StubPolicy, StubResolver};
use dnskit::dnssec::{
    Algorithm, AnswerKind, Policy, Security, SignatureProblem, TrustAnchors, Validator,
    ValidatorConfig, ValidatorError, types, verify_rrset,
};
use dnskit::wire::{Class, Edns, Header, Message, Question, Rcode, Rdata, Record, Soa, Type};

fn sha1_on() -> Policy {
    let mut p = Policy::default();
    p.allow_sha1_signatures = true;
    p
}

/// A time inside the validity of the RFC 4035 appendix A signatures.
fn april_2004() -> u64 {
    u64::from(unix(2004, 4, 20, 12, 0, 0))
}

const INCEPTION_2004: (i64, i64, i64, i64, i64, i64) = (2004, 4, 9, 18, 36, 19);
const EXPIRATION_2004: (i64, i64, i64, i64, i64, i64) = (2004, 5, 9, 18, 36, 19);

fn t((y, mo, d, h, mi, s): (i64, i64, i64, i64, i64, i64)) -> u32 {
    unix(y, mo, d, h, mi, s)
}

/// An RRSIG of RFC 4035 appendix A.
fn app_a(type_covered: Type, labels: u8, key_tag: u16, sig_b64: &str) -> dnskit::dnssec::Rrsig {
    rrsig(
        type_covered,
        5,
        labels,
        3600,
        t(EXPIRATION_2004),
        t(INCEPTION_2004),
        key_tag,
        "example",
        sig_b64,
    )
}

fn zone_keys() -> Vec<Record> {
    vec![
        dnskey_record("example", 3600, &dnskey(256, 5, RFC4035_ZSK)),
        dnskey_record("example", 3600, &dnskey(257, 5, RFC4035_KSK)),
    ]
}

fn mx(owner: &str, host: &str) -> Record {
    record(
        owner,
        3600,
        Rdata::Mx {
            preference: 1,
            exchange: name(host),
        },
    )
}

fn check(rrset: &[Record], sig: &dnskit::dnssec::Rrsig, owner: &str) {
    let v = verify_rrset(
        rrset,
        &[rrsig_record(owner, 3600, sig)],
        &zone_keys(),
        april_2004(),
        &sha1_on(),
    )
    .expect("verifies");
    assert_eq!(v.algorithm, Algorithm::RsaSha1);
    assert_eq!(v.key_tag, sig.key_tag);
    assert_eq!(v.key_index, usize::from(sig.key_tag == 9465));
}

const SOA_SIG: &str = "ONx0k36rcjaxYtcNgq6iQnpNV5+drqYAsC9h7TSJaHCqbhE67Sr6aH2xDUGcqQWu/n0UVzrFvkgO9ebarZ0GWDKcuwlM6eNB5SiX2K74l5LWDA7S/Un/IbtDq4Ay8NMNLQI7Dw7n4p8/rjkBjV7j86HyQgM5e7+miRAz8V01b0I=";
const NS_SIG: &str = "gl13F00f2U0R+SWiXXLHwsMY+qStYy5k6zfdEuivWc+wd1fmbNCyql0Tk7lHTX6UOxc8AgNf4ISFve8XqF4q+o9qlnqIzmppU3LiNeKT4FZ8RO5urFOvoMRTbQxW3U0hXWuggE4g3ZpsHv480HjMeRaZB/FRPGfJPajngcq6Kwg=";
const MX_SIG: &str = "HyDHYVT5KHSZ7HtO/vypumPmSZQrcOP3tzWB2qaKkHVPfau/DgLgS/IKENkYOGL95G4N+NzEVyNU8dcTOckT+ChPcGeVjguQ7a3Ao9Z/ZkUO6gmmUW4b89rz1PUxW4jzUxj66PTwoVtUU/iMW6OISukd1EQt7a0kygkg+PEDxdI=";
const NSEC_SIG: &str = "O0k558jHhyrC97ISHnislm4kLMW48C7U7cBmFTfhke5iVqNRVTB1STLMpgpbDIC9hcryoO0VZ9ME5xPzUEhbvGnHd5sfzgFVeGxr5Nyyq4tWSDBgIBiLQUv1ivy29vhXy7WgR62dPrZ0PWvmjfFJ5arXf4nPxp/kEowGgBRzY/U=";
const DNSKEY_SIG_KSK: &str = "ZxgauAuIj+k1YoVEOSlZfx41fcmKzTFHoweZxYnz99JVQZJ33wFS0Q0jcP7VXKkaElXk9nYJXevO/7nAbo88iWsMkSpSR6jWzYYKwfrBI/L9hjYmyVO9m6FjQ7uwM4dCP/bIuV/DKqOAK9NYNC3AHfvCV1Tp4VKDqxqG7R5tTVM=";
const DNSKEY_SIG_ZSK: &str = "eGL0s90glUqcOmloo/2y+bSzyEfKVOQViD9ZDNhLz/Yn9CQZlDVRJffACQDAUhXpU/oP34ribKBpysRXosczFrKqS5Oa0bzMOfXCXup9qHApeFIku28Vqfr8Nt7cigZLxjK+u0Ws/4lIRjKk7z5OXogYVaFzHKillDt3HRxHIZM=";
const WILDCARD_MX_SIG: &str = "OMK8rAZlepfzLWW75Dxd63jy2wswESzxDKG2f9AMN1CytCd10cYISAxfAdvXSZ7xujKAtPbctvOQ2ofO7AZJ+d01EeeQTVBPq4/6KCWhqe2XTjnkVLNvvhnc0u28aoSsG0+4InvkkOHknKxw4kX18MMR34i8lC36SR5xBni8vHI=";
const XW_MX_SIG: &str = "Il2WTZ+Bkv+OytBx4LItNW5mjB4RCwhOO8y1XzPHZmZUTVYL7LaA63f6T9ysVBzJRI3KRjAPH3U1qaYnDoN1DrWqmi9RJe4FoObkbcdm7P3Ikx70ePCoFgRz1Yq+bVVXCvGuAU4xALv3W/Y1jNSlwZ2mSWKHfxFQxPtLj8s32+k=";
const NS1_A_SIG: &str = "F1C9HVhIcs10cZU09G5yIVfKJy5yRQQ3qVet5pGhp82pzhAOMZ3K22JnmK4c+IjUeFp/to06im5FVpHtbFisdjyPq84bhTv8vrXt5AB1wNB++iAqvIfdgW4sFNC6oADb1hK8QNauw9VePJhKv/iVXSYC0b7mPSU+EOlknFpVECs=";

#[test]
fn rfc_4035_appendix_a_soa() {
    let soa = record(
        "example",
        3600,
        Rdata::Soa(Soa {
            mname: name("ns1.example"),
            rname: name("bugs.x.w.example"),
            serial: 1_081_539_377,
            refresh: 3600,
            retry: 300,
            expire: 3_600_000,
            minimum: 3600,
        }),
    );
    check(&[soa], &app_a(Type::SOA, 1, 38519, SOA_SIG), "example");
}

#[test]
fn rfc_4035_appendix_a_ns_mx_and_a() {
    let ns = [
        record("example", 3600, Rdata::Ns(name("ns1.example"))),
        record("example", 3600, Rdata::Ns(name("ns2.example"))),
    ];
    check(&ns, &app_a(Type::NS, 1, 38519, NS_SIG), "example");
    // The order the records arrive in does not matter.
    let reversed = [ns[1].clone(), ns[0].clone()];
    check(&reversed, &app_a(Type::NS, 1, 38519, NS_SIG), "example");
    check(
        &[mx("example", "xx.example")],
        &app_a(Type::MX, 1, 38519, MX_SIG),
        "example",
    );
    let a = record("ns1.example", 3600, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    check(&[a], &app_a(Type::A, 2, 38519, NS1_A_SIG), "ns1.example");
}

#[test]
fn rfc_4035_appendix_a_nsec_with_its_next_name_and_type_bit_map() {
    // example. NSEC a.example. NS SOA MX RRSIG NSEC DNSKEY
    let mut rdata = name("a.example").as_wire().to_vec();
    rdata.extend_from_slice(&[0, 7, 0x22, 0x01, 0x00, 0x00, 0x00, 0x03, 0x80]);
    let nsec = record("example", 3600, unknown(types::NSEC, rdata));
    check(&[nsec], &app_a(types::NSEC, 1, 38519, NSEC_SIG), "example");
}

#[test]
fn rfc_4035_appendix_a_dnskey_rrset_is_signed_by_each_of_two_keys() {
    let keys = zone_keys();
    for (tag, sig) in [(9465, DNSKEY_SIG_KSK), (38519, DNSKEY_SIG_ZSK)] {
        let v = verify_rrset(
            &keys,
            &[rrsig_record(
                "example",
                3600,
                &app_a(types::DNSKEY, 1, tag, sig),
            )],
            &keys,
            april_2004(),
            &sha1_on(),
        )
        .expect("verifies");
        assert_eq!(v.key_tag, tag);
    }
    // With both RRSIGs present the first that verifies is reported.
    let both = [
        rrsig_record(
            "example",
            3600,
            &app_a(types::DNSKEY, 1, 9465, DNSKEY_SIG_KSK),
        ),
        rrsig_record(
            "example",
            3600,
            &app_a(types::DNSKEY, 1, 38519, DNSKEY_SIG_ZSK),
        ),
    ];
    let v = verify_rrset(&keys, &both, &keys, april_2004(), &sha1_on()).expect("verifies");
    assert_eq!((v.rrsig_index, v.key_tag), (0, 9465));
}

#[test]
fn rfc_4035_appendix_a_wildcard_and_its_expansion() {
    let sig = app_a(Type::MX, 2, 38519, WILDCARD_MX_SIG);
    // The wildcard owner itself: Labels 2 and the owner has three labels, one of them `*`. Not an expansion.
    let v = verify_rrset(
        &[mx("*.w.example", "ai.example")],
        &[rrsig_record("*.w.example", 3600, &sig)],
        &zone_keys(),
        april_2004(),
        &sha1_on(),
    )
    .expect("the wildcard RRset");
    assert!(!v.wildcard_expanded);
    // RFC 4035 B.6, C.6: the same signature covers the answer synthesised for a.z.w.example.
    for owner in ["a.z.w.example", "A.Z.w.EXAMPLE"] {
        let v = verify_rrset(
            &[mx(owner, "ai.example")],
            &[rrsig_record(owner, 3600, &sig)],
            &zone_keys(),
            april_2004(),
            &sha1_on(),
        )
        .expect("the expanded answer");
        assert!(v.wildcard_expanded, "{owner}");
    }
    // x.w.example exists in the zone: Labels 3 equals its label count.
    let v = verify_rrset(
        &[mx("x.w.example", "xx.example")],
        &[rrsig_record(
            "x.w.example",
            3600,
            &app_a(Type::MX, 3, 38519, XW_MX_SIG),
        )],
        &zone_keys(),
        april_2004(),
        &sha1_on(),
    )
    .expect("verifies");
    assert!(!v.wildcard_expanded);
}

#[test]
fn rfc_4035_appendix_a_needs_the_sha1_policy_and_the_validity_interval() {
    let sig = app_a(Type::MX, 1, 38519, MX_SIG);
    let rrset = [mx("example", "xx.example")];
    let sigs = [rrsig_record("example", 3600, &sig)];
    let keys = zone_keys();
    let problems = |now: u64, p: &Policy| {
        verify_rrset(&rrset, &sigs, &keys, now, p)
            .expect_err("fails")
            .problems()
            .into_iter()
            .cloned()
            .collect::<Vec<_>>()
    };
    // Off by default (RFC 9905 2).
    assert_eq!(
        problems(april_2004(), &Policy::default()),
        vec![SignatureProblem::DisabledAlgorithm(5)]
    );
    // The interval is closed: the second before the inception, the first and last second, the second after.
    let on = sha1_on();
    assert_eq!(
        problems(u64::from(t(INCEPTION_2004)) - 1, &on),
        vec![SignatureProblem::NotYetValid]
    );
    for now in [t(INCEPTION_2004), t(EXPIRATION_2004)] {
        assert!(verify_rrset(&rrset, &sigs, &keys, u64::from(now), &on).is_ok());
    }
    assert_eq!(
        problems(u64::from(t(EXPIRATION_2004)) + 1, &on),
        vec![SignatureProblem::Expired]
    );
    // Skew forgives the second after.
    let mut skewed = on.clone();
    skewed.clock_skew = 1;
    assert!(
        verify_rrset(
            &rrset,
            &sigs,
            &keys,
            u64::from(t(EXPIRATION_2004)) + 1,
            &skewed
        )
        .is_ok()
    );
    assert!(
        verify_rrset(
            &rrset,
            &sigs,
            &keys,
            u64::from(t(INCEPTION_2004)) - 1,
            &skewed
        )
        .is_ok()
    );
}

#[test]
fn the_ttl_cap_is_the_least_of_the_ttls_and_the_time_left() {
    let rrset = [mx("example", "xx.example")];
    let sig = app_a(Type::MX, 1, 38519, MX_SIG);
    let go = |ttl: u32, sig_ttl: u32, now: u64| {
        let mut r = rrset[0].clone();
        r.ttl = dnskit::wire::Ttl::from_wire(ttl);
        verify_rrset(
            &[r],
            &[rrsig_record("example", sig_ttl, &sig)],
            &zone_keys(),
            now,
            &sha1_on(),
        )
        .expect("verifies")
        .ttl_cap
    };
    // A decremented TTL on the records does not break the signature, and caps the result.
    assert_eq!(go(100, 3600, april_2004()), 100);
    assert_eq!(go(3600, 50, april_2004()), 50);
    assert_eq!(go(3600, 3600, april_2004()), 3600);
    // Never more than the TTL the RRSIG says the RRset had, whatever the copies in a response claim.
    assert_eq!(go(7200, 7200, april_2004()), 3600);
    // Ten seconds before the expiration, ten seconds are left.
    assert_eq!(go(3600, 3600, u64::from(t(EXPIRATION_2004)) - 10), 10);
}

fn net_a() -> Record {
    record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 91)),
    )
}

#[test]
fn rfc_5702_6_rsa_sha_512() {
    // The key is 1024 bits.
    let key = dnskey(256, 10, RFC5702_SHA512_KEY);
    let sig = rrsig(
        Type::A,
        10,
        3,
        3600,
        t((2030, 1, 1, 0, 0, 0)),
        t((2000, 1, 1, 0, 0, 0)),
        3740,
        "example.net",
        "tsb4wnjRUDnB1BUi+t6TMTXThjVnG+eCkWqjvvjhzQL1d0YRoOe0CbxrVDYd0xDtsuJRaeUw1ep94PzEWzr0iGYgZBWm/zpq+9fOuagYJRfDqfReKBzMweOLDiNa8iP5g9vMhpuv6OPlvpXwm9Sa9ZXIbNl1MBGk0fthPgxdDLw=",
    );
    let keys = [dnskey_record("example.net", 3600, &key)];
    let v = verify_rrset(
        &[net_a()],
        &[rrsig_record("www.example.net", 3600, &sig)],
        &keys,
        u64::from(t((2010, 6, 1, 0, 0, 0))),
        &Policy::default(),
    )
    .expect("verifies");
    assert_eq!((v.algorithm, v.key_tag), (Algorithm::RsaSha512, 3740));
}

#[test]
fn rfc_5702_6_rsa_sha_256_with_a_512_bit_key() {
    // docs/dnssec-design.md expected cryptokit to refuse this 512-bit key; at the pinned revision it does not.
    let key = dnskey(256, 8, RFC5702_SHA256_KEY);
    let sig = rrsig(
        Type::A,
        8,
        3,
        3600,
        t((2030, 1, 1, 0, 0, 0)),
        t((2000, 1, 1, 0, 0, 0)),
        9033,
        "example.net",
        "kRCOH6u7l0QGy9qpC9l1sLncJcOKFLJ7GhiUOibu4teYp5VE9RncriShZNz85mwlMgNEacFYK/lPtPiVYP4bwg==",
    );
    let keys = [dnskey_record("example.net", 3600, &key)];
    let go = |p: &Policy| {
        verify_rrset(
            &[net_a()],
            &[rrsig_record("www.example.net", 3600, &sig)],
            &keys,
            u64::from(t((2010, 6, 1, 0, 0, 0))),
            p,
        )
    };
    // The default policy wants 1024 bits at least, so it refuses the key with its own reason; RFC 5702 2.1 allows 512
    // bits, and a caller that validates such a zone lowers the field.
    assert_eq!(
        go(&Policy::default()).expect_err("too small").problems(),
        vec![&SignatureProblem::KeyOutOfLimits]
    );
    let mut lowered = Policy::default();
    lowered.limits.min_rsa_bits = 512;
    assert!(go(&lowered).is_ok());
}

fn net_sig(
    alg: u8,
    tag: u16,
    exp: (i64, i64, i64, i64, i64, i64),
    inc: (i64, i64, i64, i64, i64, i64),
    b64: &str,
) -> dnskit::dnssec::Rrsig {
    rrsig(
        Type::A,
        alg,
        3,
        3600,
        t(exp),
        t(inc),
        tag,
        "example.net",
        b64,
    )
}

#[test]
fn rfc_6605_6_ecdsa_p256_and_p384() {
    let a = record(
        "www.example.net",
        3600,
        Rdata::A(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let cases = [
        (
            dnskey(257, 13, RFC6605_P256_KEY),
            net_sig(
                13,
                55648,
                (2010, 9, 9, 10, 4, 39),
                (2010, 8, 12, 10, 4, 39),
                "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==",
            ),
            Algorithm::EcdsaP256Sha256,
        ),
        (
            dnskey(257, 14, RFC6605_P384_KEY),
            net_sig(
                14,
                10771,
                (2010, 9, 9, 10, 20, 25),
                (2010, 8, 12, 10, 20, 25),
                "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm",
            ),
            Algorithm::EcdsaP384Sha384,
        ),
    ];
    for (key, sig, algorithm) in cases {
        let keys = [dnskey_record("example.net", 3600, &key)];
        let v = verify_rrset(
            std::slice::from_ref(&a),
            &[rrsig_record("www.example.net", 3600, &sig)],
            &keys,
            u64::from(t((2010, 8, 20, 0, 0, 0))),
            &Policy::default(),
        )
        .expect("verifies");
        assert_eq!(v.algorithm, algorithm);
    }
}

#[test]
fn rfc_8080_6_ed25519_with_erratum_4935() {
    // Verified erratum 4935: the RRSIG is `MX 15 2 3600`, with the algorithm and the Labels of example.com. (two).
    let mx = record(
        "example.com",
        3600,
        Rdata::Mx {
            preference: 10,
            exchange: name("mail.example.com"),
        },
    );
    let sig = rrsig(
        Type::MX,
        15,
        2,
        3600,
        1_440_021_600,
        1_438_207_200,
        3613,
        "example.com",
        "oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg==",
    );
    let keys = [dnskey_record(
        "example.com",
        3600,
        &dnskey(257, 15, RFC8080_ED25519_1),
    )];
    let v = verify_rrset(
        &[mx],
        &[rrsig_record("example.com", 3600, &sig)],
        &keys,
        1_439_000_000,
        &Policy::default(),
    )
    .expect("verifies");
    assert_eq!((v.algorithm, v.key_tag), (Algorithm::Ed25519, 3613));
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 4035 appendix A through the Validator

fn reply(qname: &str, qtype: Type, answers: Vec<Record>) -> Message {
    let edns = Edns {
        udp_payload: 1232,
        extended_rcode: 0,
        version: 0,
        flags: 0x8000,
        options: Vec::new(),
    };
    Message {
        header: Header {
            qr: true,
            aa: true,
            rd: true,
            ra: true,
            rcode: Rcode::NOERROR,
            ..Header::default()
        },
        questions: vec![Question {
            name: name(qname),
            qtype,
            qclass: Class::IN,
        }],
        answers,
        authority: Vec::new(),
        additional: vec![edns.to_record()],
    }
}

/// The zone of RFC 4035 appendix A as a network: `ns1.example. A` and the DNSKEY RRset, each with the RRSIGs of the RFC.
fn appendix_a_net() -> Net {
    let mut net = Net::new();
    let a = record("ns1.example", 3600, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
    let sig = rrsig_record("ns1.example", 3600, &app_a(Type::A, 2, 38519, NS1_A_SIG));
    net.put(&reply("ns1.example", Type::A, vec![a, sig]));
    let mut keys = zone_keys();
    keys.push(rrsig_record(
        "example",
        3600,
        &app_a(types::DNSKEY, 1, 9465, DNSKEY_SIG_KSK),
    ));
    net.put(&reply("example", types::DNSKEY, keys));
    net
}

fn appendix_a_anchor() -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    anchors.push_dnskey(name("example"), dnskey(257, 5, RFC4035_KSK));
    anchors
}

#[test]
fn rfc_4035_appendix_a_validates_end_to_end_with_sha1_signatures_on() {
    // The anchor is the appendix's key signing key, the clock is inside its April 2004 validity, and the policy allows
    // RSASHA1 (algorithm 5, RFC 9905 2): the A record of ns1.example. is Secure, through the DNSKEY RRset and its RRSIG.
    let mut config = ValidatorConfig::default();
    config.policy.allow_sha1_signatures = true;
    let mut v = validator_with(appendix_a_anchor(), config);
    let mut net = appendix_a_net();
    let mut val = v
        .validate(name("ns1.example"), Type::A, secs(0), april_2004())
        .expect("a question the validator can ask");
    let got = net.run(&mut v, &mut val, secs(0)).0.expect("validates");
    assert_eq!(got.kind, AnswerKind::Positive);
    assert_eq!(got.security, Security::Secure);
    assert_eq!(got.records.len(), 1);
    // The signatures expire on 2004-05-09: a month later the same answer is Bogus, not Insecure.
    let mut v = validator_with(appendix_a_anchor(), {
        let mut c = ValidatorConfig::default();
        c.policy.allow_sha1_signatures = true;
        c
    });
    let mut net = appendix_a_net();
    let late = u64::from(t(EXPIRATION_2004)) + 86_400;
    let mut val = v
        .validate(name("ns1.example"), Type::A, secs(0), late)
        .expect("a question the validator can ask");
    assert!(net.run(&mut v, &mut val, secs(0)).0.is_err());
}

#[test]
fn rfc_4035_appendix_a_anchor_is_refused_while_sha1_signatures_are_off() {
    // By default algorithm 5 is unsupported (RFC 9905 2), and a trust anchor nothing here can use would make its zone
    // Insecure, so the validator refuses to be built with it.
    let stub = StubResolver::new(StubPolicy::default(), 1).unwrap();
    let built = Validator::new(stub, appendix_a_anchor(), ValidatorConfig::default());
    assert!(
        matches!(built, Err(ValidatorError::UnusableAnchor)),
        "{:?}",
        built.map(|_| ())
    );
}
