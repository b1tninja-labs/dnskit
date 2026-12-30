//! The NSEC3 hash, base32hex and hash order, against the vectors printed in RFC 5155 appendices A and B, RFC 7129
//! appendix C and RFC 9824 section 4.

#![cfg(feature = "dnssec")]

#[path = "dnssec_denial_support/mod.rs"]
mod denial_support;

use denial_support::n;
use dnskit::dnssec::denial::{base32hex_decode, base32hex_encode, nsec3_covers, nsec3_hash};

fn h(name: &str, salt: &[u8], iterations: u16) -> String {
    base32hex_encode(&nsec3_hash(&n(name), 1, iterations, salt).expect("SHA-1"))
}

const SALT_5155: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

#[test]
fn rfc5155_appendix_a_hashes() {
    for (name, hash) in [
        ("example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"),
        ("a.example.", "35mthgpgcu1qg68fab165klnsnk3dpvl"),
        ("ai.example.", "gjeqe526plbf1g8mklp59enfd789njgi"),
        ("ns1.example.", "2t7b4g4vsa5smi47k61mv5bv1a22bojr"),
        ("ns2.example.", "q04jkcevqvmu85r014c7dkba38o0ji5r"),
        ("w.example.", "k8udemvp1j2f7eg6jebps17vp3n8i58h"),
        ("*.w.example.", "r53bq7cc2uvmubfu5ocmm6pers9tk9en"),
        ("x.w.example.", "b4um86eghhds6nea196smvmlo4ors995"),
        ("y.w.example.", "ji6neoaepv8b5o6k4ev33abha8ht9fgc"),
        ("x.y.w.example.", "2vptu5timamqttgl4luu9kg21e0aor3s"),
        ("xx.example.", "t644ebqk9bibcna874givr6joj62mlhv"),
        (
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.",
            "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
        ),
    ] {
        assert_eq!(h(name, &SALT_5155, 12), hash, "{name}");
    }
}

#[test]
fn rfc5155_appendix_b_hashes() {
    for (name, hash) in [
        ("c.x.w.example.", "0va5bpr2ou0vk0lbqeeljri88laipsfh"),
        ("*.x.w.example.", "92pqneegtaue7pjatc3l3qnk738c6v5m"),
        ("c.example.", "4g6p9u5gvfshp30pqecj98b3maqbn1ck"),
        ("z.w.example.", "qlu7gtfaeh0ek0c05ksfhdpbcgglbe03"),
    ] {
        assert_eq!(h(name, &SALT_5155, 12), hash, "{name}");
    }
}

#[test]
fn rfc7129_appendix_c_hashes() {
    // Salt DEAD, two iterations.
    for (name, hash) in [
        ("a.example.org.", "04sknapca5al7qos3km2l9tl3p5okq4c"),
        ("1.h.example.org.", "117gercprcjgg8j04ev1ndrk8d1jt14k"),
        ("example.org.", "15bg9l6359f5ch23e34ddua6n1rihl9h"),
        ("h.example.org.", "1avvqn74sg75ukfvf25dgcethgq638ek"),
        ("*.example.org.", "22670trplhsr72pqqmedltg1kdqeolb7"),
        ("3.example.org.", "75b9id679qqov6ldfhd8ocshsssb6jvq"),
        ("2.example.org.", "7t70drg4ekc28v93q7gnbleopa7vlp6q"),
        ("3.3.example.org.", "8555t7qegau7pjtksnbchg4td2m0jnpj"),
        ("d.example.org.", "a6edkb6v8vl5ol8jnqqlt74qmj7heb84"),
        ("*.2.example.org.", "fbq73bfkjlrkdoqs27k5qf81aqqd7hho"),
        ("b.example.org.", "iuu8l5lmt76jeltp0bir3tmg4u3uu8e7"),
        ("x.2.example.org.", "ndtu6dste50pr4a1f2qvr1v31g00i2i1"),
    ] {
        assert_eq!(h(name, &[0xde, 0xad], 2), hash, "{name}");
    }
}

#[test]
fn rfc9824_section_4_hash_and_its_successor() {
    // Parameters 1 0 0 -: no iterations, no salt.
    let hash = nsec3_hash(&n("a.example.com."), 1, 0, &[]).expect("SHA-1");
    assert_eq!(
        base32hex_encode(&hash).to_ascii_uppercase(),
        "H64KFA4P1ACER2EBPS9QSDK6DNP8B3JQ"
    );
    // The next hashed owner name is the hash plus one.
    let mut next = hash;
    *next.last_mut().expect("20 octets") += 1;
    assert_eq!(
        base32hex_encode(&next).to_ascii_uppercase(),
        "H64KFA4P1ACER2EBPS9QSDK6DNP8B3JR"
    );
}

#[test]
fn the_name_is_hashed_in_its_canonical_form() {
    let a = nsec3_hash(&n("Example."), 1, 12, &SALT_5155);
    assert_eq!(a, nsec3_hash(&n("example."), 1, 12, &SALT_5155));
    assert_eq!(
        nsec3_hash(&n("A.EXAMPLE."), 1, 3, &[1]),
        nsec3_hash(&n("a.example."), 1, 3, &[1])
    );
    // A wildcard is hashed as the name with `*` in it, not expanded.
    assert_ne!(
        nsec3_hash(&n("*.w.example."), 1, 0, &[]),
        nsec3_hash(&n("w.example."), 1, 0, &[])
    );
}

#[test]
fn iterations_and_salt_change_the_hash() {
    let base = nsec3_hash(&n("example."), 1, 0, &[]);
    assert_ne!(base, nsec3_hash(&n("example."), 1, 1, &[]));
    assert_ne!(base, nsec3_hash(&n("example."), 1, 0, &[0]));
}

#[test]
fn only_sha1_is_a_hash_algorithm() {
    // RFC 5155 section 8.1: a validator ignores the others.
    for alg in [0, 2, 3, 255] {
        assert_eq!(nsec3_hash(&n("example."), alg, 0, &[]), None);
    }
}

#[test]
fn the_most_iterations_cost_no_more_than_an_answer() {
    // 65536 SHA-1 invocations: the public function does not budget, the proofs do.
    assert!(nsec3_hash(&n("example."), 1, u16::MAX, &[7; 255]).is_some());
}

#[test]
fn base32hex_round_trips_and_is_strict() {
    let hash = nsec3_hash(&n("example."), 1, 0, &[]).expect("SHA-1");
    let text = base32hex_encode(&hash);
    assert_eq!(text.len(), 32);
    assert_eq!(
        base32hex_decode(text.as_bytes()).as_deref(),
        Some(&hash[..])
    );
    // Either case.
    assert_eq!(
        base32hex_decode(text.to_ascii_uppercase().as_bytes()).as_deref(),
        Some(&hash[..])
    );
    // RFC 4648 section 10 vectors, lowercase and without padding.
    for (raw, enc) in [
        (&b""[..], ""),
        (b"f", "co"),
        (b"fo", "cpng"),
        (b"foo", "cpnmu"),
        (b"foob", "cpnmuog"),
        (b"fooba", "cpnmuoj1"),
        (b"foobar", "cpnmuoj1e8"),
    ] {
        assert_eq!(base32hex_encode(raw), enc);
        assert_eq!(base32hex_decode(enc.as_bytes()).as_deref(), Some(raw));
    }
    // Standard base32 letters past `v`, padding, digits out of range, and a tail that is not zero.
    for bad in ["w", "z", "co======", "cp=", "c", "cp", "-", "c o"] {
        assert_eq!(base32hex_decode(bad.as_bytes()), None, "{bad}");
    }
}

#[test]
fn hash_order_is_the_order_of_the_base32hex_strings() {
    // RFC 5155 section 1.3: base32hex preserves the order of the hashes, which standard base32 would not.
    let names = [
        "example.",
        "a.example.",
        "ai.example.",
        "ns1.example.",
        "xx.example.",
        "w.example.",
    ];
    let mut hashes: Vec<[u8; 20]> = names
        .iter()
        .map(|x| nsec3_hash(&n(x), 1, 12, &SALT_5155).expect("SHA-1"))
        .collect();
    hashes.sort_unstable();
    let strings: Vec<String> = hashes.iter().map(|x| base32hex_encode(x)).collect();
    let mut sorted = strings.clone();
    sorted.sort_unstable();
    assert_eq!(strings, sorted);
}

fn d(s: &str) -> Vec<u8> {
    base32hex_decode(s.as_bytes()).expect("base32hex")
}

#[test]
fn rfc5155_appendix_a_ring_covers_by_hash_order() {
    let ring = [
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
        "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
        "2vptu5timamqttgl4luu9kg21e0aor3s",
        "35mthgpgcu1qg68fab165klnsnk3dpvl",
        "b4um86eghhds6nea196smvmlo4ors995",
        "gjeqe526plbf1g8mklp59enfd789njgi",
        "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
        "k8udemvp1j2f7eg6jebps17vp3n8i58h",
        "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
        "q04jkcevqvmu85r014c7dkba38o0ji5r",
        "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
        "t644ebqk9bibcna874givr6joj62mlhv",
    ];
    let covers =
        |i: usize, hash: &str| nsec3_covers(&d(ring[i]), &d(ring[(i + 1) % ring.len()]), &d(hash));
    // H(c.example) falls under 35mt..., which is Opt-Out in RFC 5155 B.3.
    assert!(covers(3, "4g6p9u5gvfshp30pqecj98b3maqbn1ck"));
    assert!(!covers(2, "4g6p9u5gvfshp30pqecj98b3maqbn1ck"));
    // Equal to the owner: a match, not a cover. Equal to the next: the next record's.
    assert!(!covers(3, ring[3]));
    assert!(!covers(3, ring[4]));
    // The last record wraps: it covers what is above its owner and what is below the first record's.
    assert!(covers(11, "ufc8dfrqthliduhjk4sr4igccaho5t8j")); // H(o.example)
    assert!(covers(11, "06pjpo0bna507odhmdh856ignbmhtjf3")); // H(a.c.x.w.example)
    assert!(!covers(11, ring[0]));
    assert!(!covers(11, ring[11]));
    assert!(!covers(11, "4g6p9u5gvfshp30pqecj98b3maqbn1ck"));
    // A name above the last owner is not covered by the first record.
    assert!(!covers(0, "ufc8dfrqthliduhjk4sr4igccaho5t8j"));
}

#[test]
fn a_ring_of_one_covers_every_hash_but_its_own() {
    let only = d("2t7b4g4vsa5smi47k61mv5bv1a22bojr");
    assert!(nsec3_covers(
        &only,
        &only,
        &d("0p9mhaveqvm6t7vbl5lop2u3t2rp3tom")
    ));
    assert!(nsec3_covers(
        &only,
        &only,
        &d("t644ebqk9bibcna874givr6joj62mlhv")
    ));
    assert!(!nsec3_covers(&only, &only, &only));
}

#[test]
fn hashes_of_unequal_lengths_cover_nothing() {
    let a = d("2t7b4g4vsa5smi47k61mv5bv1a22bojr");
    let b = d("35mthgpgcu1qg68fab165klnsnk3dpvl");
    assert!(nsec3_covers(&a, &b, &d("2vptu5timamqttgl4luu9kg21e0aor3s")));
    assert!(!nsec3_covers(
        &a[..19],
        &b,
        &d("2vptu5timamqttgl4luu9kg21e0aor3s")
    ));
    assert!(!nsec3_covers(
        &a,
        &b[..19],
        &d("2vptu5timamqttgl4luu9kg21e0aor3s")
    ));
    assert!(!nsec3_covers(&a, &b, &a[..19]));
}
