//! Key tags and DS digests against the RFC examples.

#![cfg(feature = "dnssec")]

#[path = "dnssec_common/mod.rs"]
mod common;

use common::{
    RFC4034_DSKEY, RFC4035_KSK, RFC4035_ZSK, RFC5702_SHA256_KEY, RFC5702_SHA512_KEY,
    RFC6605_P256_KEY, RFC6605_P384_KEY, RFC8080_ED448_1, RFC8080_ED448_2, RFC8080_ED25519_1,
    RFC8080_ED25519_2, dnskey, hex, name,
};
use dnskit::dnssec::{Dnskey, Ds, Policy, ds_digest, usable_ds};

fn ds(key_tag: u16, algorithm: u8, digest_type: u8, digest_hex: &str) -> Ds {
    Ds {
        key_tag,
        algorithm,
        digest_type,
        digest: hex(digest_hex),
    }
}

#[test]
fn key_tags_of_the_rfc_examples() {
    let cases: [(&str, u16, u8, u16, &str); 11] = [
        // (key, flags, algorithm, tag, where)
        (RFC4034_DSKEY, 256, 5, 60485, "RFC 4034 5.4"),
        (RFC4035_ZSK, 256, 5, 38519, "RFC 4035 appendix A"),
        (RFC4035_KSK, 257, 5, 9465, "RFC 4035 appendix A"),
        (RFC5702_SHA256_KEY, 256, 8, 9033, "RFC 5702 6.1"),
        (RFC5702_SHA512_KEY, 256, 10, 3740, "RFC 5702 6.2"),
        (RFC6605_P256_KEY, 257, 13, 55648, "RFC 6605 6.1"),
        (RFC6605_P384_KEY, 257, 14, 10771, "RFC 6605 6.2"),
        (RFC8080_ED25519_1, 257, 15, 3613, "RFC 8080 6.1"),
        (RFC8080_ED25519_2, 257, 15, 35217, "RFC 8080 6.1"),
        (RFC8080_ED448_1, 257, 16, 9713, "RFC 8080 6.2"),
        (RFC8080_ED448_2, 257, 16, 38353, "RFC 8080 6.2"),
    ];
    for (key, flags, algorithm, tag, from) in cases {
        assert_eq!(dnskey(flags, algorithm, key).key_tag(), tag, "{from}");
    }
}

#[test]
fn key_tag_keeps_the_carry_of_erratum_4552() {
    // Groups 0xffff and 0x0000: the sum is 65535, so the tag is 65535. Reduction modulo 65535 would say 0.
    let k = Dnskey {
        flags: 0xffff,
        protocol: 0,
        algorithm: 0,
        public_key: vec![],
    };
    assert_eq!(k.key_tag(), 0xffff);
    // Groups 0xffff, 0x0000 and 0x0001: the sum is 0x10000, and the carry added back gives 1.
    let k = Dnskey {
        flags: 0xffff,
        protocol: 0,
        algorithm: 0,
        public_key: vec![0, 1],
    };
    assert_eq!(k.key_tag(), 1);
}

#[test]
fn key_tag_of_algorithm_1_is_the_second_and_third_to_last_octets() {
    // RFC 6840 5.5 and verified erratum 193: not the fourth-to-last and third-to-last of RFC 4034 B.1.
    let k = Dnskey {
        flags: 256,
        protocol: 3,
        algorithm: 1,
        public_key: vec![9, 9, 0xab, 0xcd, 0xef],
    };
    assert_eq!(k.key_tag(), 0xabcd);
    let short = Dnskey {
        public_key: vec![1, 2],
        ..k
    };
    assert_eq!(short.key_tag(), 0);
}

#[test]
fn ds_digests_of_the_rfc_examples() {
    let owner = name("dskey.example.com");
    let key = dnskey(256, 5, RFC4034_DSKEY);
    // RFC 4034 5.4: SHA-1.
    let sha1 = hex("2BB183AF5F22588179A53B0A98631FAD1A292118");
    assert_eq!(ds_digest(&owner, &key, 1), Some(sha1.clone()));
    // RFC 4509 2.3: SHA-256 of the same key.
    let sha256 = hex("D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A");
    assert_eq!(ds_digest(&owner, &key, 2), Some(sha256.clone()));
    // The owner name is lowercased before it is hashed, so any case gives the same DS.
    assert_eq!(
        ds_digest(&name("DSKey.Example.COM"), &key, 2),
        Some(sha256.clone())
    );
    // A digest type that is not computed here.
    assert_eq!(ds_digest(&owner, &key, 3), None);
    assert_eq!(ds_digest(&owner, &key, 0), None);

    assert!(ds(60485, 5, 1, "2BB183AF5F22588179A53B0A98631FAD1A292118").matches(&owner, &key));
    assert!(
        ds(
            60485,
            5,
            2,
            "D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
        )
        .matches(&owner, &key)
    );
}

#[test]
fn ds_digests_of_rfc_6605_and_rfc_8080() {
    let net = name("example.net");
    let com = name("example.com");
    let cases = [
        (
            &net,
            dnskey(257, 13, RFC6605_P256_KEY),
            55648u16,
            13u8,
            2u8,
            "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
        ),
        (
            &net,
            dnskey(257, 14, RFC6605_P384_KEY),
            10771,
            14,
            4,
            "72d7b62976ce06438e9c0bf319013cf801f09ecc84b8d7e9495f27e305c6a9b0563a9b5f4d288405c3008a946df983d6",
        ),
        (
            &com,
            dnskey(257, 15, RFC8080_ED25519_1),
            3613,
            15,
            2,
            "3aa5ab37efce57f737fc1627013fee07bdf241bd10f3b1964ab55c78e79a304b",
        ),
        (
            &com,
            dnskey(257, 15, RFC8080_ED25519_2),
            35217,
            15,
            2,
            "401781b934e392de492ec77ae2e15d70f6575a1c0bc59c5275c04ebe80c6614c",
        ),
        (
            &com,
            dnskey(257, 16, RFC8080_ED448_1),
            9713,
            16,
            2,
            "6ccf18d5bc5d7fc2fceb1d59d17321402f2aa8d368048db93dd811f5cb2b19c7",
        ),
        (
            &com,
            dnskey(257, 16, RFC8080_ED448_2),
            38353,
            16,
            2,
            "645ff078b3568f5852b70cb60e8e696cc77b75bfaaffc118cf79cbda1ba28af4",
        ),
    ];
    for (owner, key, tag, alg, digest_type, digest) in cases {
        let d = ds(tag, alg, digest_type, digest);
        assert!(d.matches(owner, &key), "key tag {tag}");
        // Another owner name, another key tag or algorithm, another digest: not this key.
        assert!(!d.matches(&name("example.org"), &key), "{tag} owner");
        assert!(
            !Ds {
                key_tag: tag ^ 1,
                ..d.clone()
            }
            .matches(owner, &key),
            "{tag} tag"
        );
        assert!(
            !Ds {
                algorithm: alg ^ 1,
                ..d.clone()
            }
            .matches(owner, &key),
            "{tag} alg"
        );
        let mut bad = d.clone();
        bad.digest[0] ^= 0x80;
        assert!(!bad.matches(owner, &key), "{tag} digest");
        // The key itself changed: a zero flag bit, which moves the key tag too, so only a forced tag shows the digest.
        let mut other = key.clone();
        other.public_key[3] ^= 1;
        let forged = Ds {
            key_tag: other.key_tag(),
            ..d.clone()
        };
        assert!(!forged.matches(owner, &other), "{tag} key");
    }
}

#[test]
fn a_ds_never_names_a_key_that_is_not_a_zone_key_or_not_protocol_3() {
    let owner = name("example.net");
    let mut key = dnskey(257, 13, RFC6605_P256_KEY);
    let d = ds(
        55648,
        13,
        2,
        "b4c8c1fe2e7477127b27115656ad6256f424625bf5c1e2770ce6d6e37df61d17",
    );
    assert!(d.matches(&owner, &key));
    key.protocol = 4;
    assert!(!d.matches(&owner, &key));
    // The protocol is part of the RDATA, so the old DS no longer fits anyway; rebuild one that does, so that only the
    // protocol rule can refuse it.
    let fitted = Ds {
        key_tag: key.key_tag(),
        algorithm: 13,
        digest_type: 2,
        digest: ds_digest(&owner, &key, 2).expect("digest"),
    };
    assert!(!fitted.matches(&owner, &key));
    key.protocol = 3;
    assert!(d.matches(&owner, &key));
    // Clearing the zone key flag changes the key tag, the digest and the flag: the DS is rebuilt to fit the new key
    // so that only the flag rule can refuse it.
    let mut not_zone = dnskey(1, 13, RFC6605_P256_KEY);
    let d2 = Ds {
        key_tag: not_zone.key_tag(),
        algorithm: 13,
        digest_type: 2,
        digest: ds_digest(&owner, &not_zone, 2).expect("digest"),
    };
    assert!(!d2.matches(&owner, &not_zone));
    not_zone.flags = 257;
    let d3 = Ds {
        key_tag: not_zone.key_tag(),
        digest: ds_digest(&owner, &not_zone, 2).expect("digest"),
        ..d2
    };
    assert!(d3.matches(&owner, &not_zone));
}

#[test]
fn usable_ds_follows_rfc_6840_5_2_rfc_9905_and_rfc_4509_3() {
    let off = Policy::default();
    let mut on = Policy::default();
    on.allow_sha1_signatures = true;
    let mk = |alg: u8, digest_type: u8| Ds {
        key_tag: 1,
        algorithm: alg,
        digest_type,
        digest: vec![
            0;
            match digest_type {
                1 => 20,
                2 => 32,
                4 => 48,
                _ => 4,
            }
        ],
    };
    // A digest type nobody here computes, and an algorithm nobody here verifies, are disregarded.
    let set = [mk(13, 3), mk(17, 2), mk(13, 2)];
    assert_eq!(usable_ds(&set, &off), vec![&set[2]]);
    // RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7): disregarded unless the policy turns the SHA-1 algorithms on.
    let sha1_zone = [mk(5, 2), mk(7, 2)];
    assert_eq!(usable_ds(&sha1_zone, &off).len(), 0);
    assert_eq!(usable_ds(&sha1_zone, &on).len(), 2);
    // A SHA-1 digest yields to a stronger one in the same set that is itself usable...
    let both = [mk(13, 1), mk(13, 2)];
    assert_eq!(usable_ds(&both, &off), vec![&both[1]]);
    let both = [mk(13, 1), mk(14, 4)];
    assert_eq!(usable_ds(&both, &off), vec![&both[1]]);
    // ...and stands alone otherwise, as when the stronger one is for an algorithm nothing here verifies.
    let weird = [mk(13, 1), mk(17, 2)];
    assert_eq!(usable_ds(&weird, &off), vec![&weird[0]]);
    let alone = [mk(13, 1)];
    assert_eq!(usable_ds(&alone, &off).len(), 1);
}

#[test]
fn usable_ds_keeps_sha1_digests_when_the_policy_says_not_to_ignore_them() {
    let mut keep = Policy::default();
    keep.ignore_sha1_ds_when_stronger = false;
    let mk = |alg: u8, digest_type: u8| Ds {
        key_tag: 1,
        algorithm: alg,
        digest_type,
        digest: vec![0; if digest_type == 1 { 20 } else { 32 }],
    };
    // Every usable DS counts, in the set's order; what is unusable for another reason still does not.
    let both = [mk(13, 1), mk(13, 2)];
    assert_eq!(usable_ds(&both, &keep), vec![&both[0], &both[1]]);
    let unusable = [mk(17, 2), mk(13, 1), mk(13, 3)];
    assert_eq!(usable_ds(&unusable, &keep), vec![&unusable[1]]);
    assert_eq!(usable_ds(&both, &Policy::default()), vec![&both[1]]);
}

#[test]
fn a_sha1_ds_is_dropped_only_for_a_sha256_ds_that_could_be_used() {
    // RFC 4509 3 ignores SHA-1 digests when SHA-256 ones are present; RFC 6840 5.2 says a DS with an unsupported
    // algorithm is disregarded, so it is not one that is "present": it must not take the usable SHA-1 DS with it, which
    // would leave nothing and make the zone Insecure.
    let off = Policy::default();
    let mk = |alg: u8, digest_type: u8| Ds {
        key_tag: 1,
        algorithm: alg,
        digest_type,
        digest: vec![0; if digest_type == 1 { 20 } else { 32 }],
    };
    let unassigned = [mk(17, 2), mk(13, 1)];
    assert_eq!(usable_ds(&unassigned, &off), vec![&unassigned[1]]);
    let gost = [mk(8, 1), mk(12, 2)];
    assert_eq!(usable_ds(&gost, &off), vec![&gost[0]]);
    // RSASHA1 with SHA-1 signatures off is unsupported too.
    let sha1_alg = [mk(5, 2), mk(13, 1)];
    assert_eq!(usable_ds(&sha1_alg, &off), vec![&sha1_alg[1]]);
    // Both usable: the SHA-1 one yields, in either order.
    let both = [mk(8, 1), mk(13, 2)];
    assert_eq!(usable_ds(&both, &off), vec![&both[1]]);
    let both = [mk(13, 2), mk(8, 1)];
    assert_eq!(usable_ds(&both, &off), vec![&both[0]]);
}

#[test]
fn a_revoked_key_has_another_tag_and_digest_and_no_ds_matches_it() {
    // RFC 5011 2.1: the REVOKE bit is part of the RDATA, so it changes the fingerprint. A DS made from the revoked key
    // does not authenticate it either, since a revoked key must not be used for anything (RFC 5011 2.1, 3).
    let owner = name("example.net");
    let key = dnskey(257, 13, RFC6605_P256_KEY);
    let revoked = Dnskey {
        flags: 0x0101 | Dnskey::REVOKE,
        ..key.clone()
    };
    assert!(!key.is_revoked() && revoked.is_revoked());
    assert_eq!(revoked.key_tag(), key.key_tag() + 0x80);
    let digest = |k: &Dnskey| ds_digest(&owner, k, 2).unwrap();
    assert_ne!(digest(&key), digest(&revoked));
    let ds_of = |k: &Dnskey| Ds {
        key_tag: k.key_tag(),
        algorithm: 13,
        digest_type: 2,
        digest: digest(k),
    };
    assert!(ds_of(&key).matches(&owner, &key));
    assert!(!ds_of(&key).matches(&owner, &revoked));
    assert!(!ds_of(&revoked).matches(&owner, &revoked));
}
