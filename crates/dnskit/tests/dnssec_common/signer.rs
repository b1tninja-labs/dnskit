//! A test-only zone signer, and the authoritative answers of the zones it signs.
//!
//! The captured responses of `tests/dnssec_fixtures` are real and cover only RSA and ECDSA P-256 zones with NSEC and one
//! NSEC3 zone. This builds the rest: a [`ZoneBuilder`] takes an apex, records and an algorithm, makes the keys from a
//! seed (a tiny PRNG, no randomness dependency, so every run signs the same bytes), the DNSKEY RRset, a DS for the
//! parent, an RRSIG over every RRset, and an NSEC or NSEC3 chain. A [`World`] holds several zones and answers any
//! question the way an authoritative server would (positive answer, CNAME, ANY, wildcard expansion, NODATA, name
//! error, referral, the DS of a delegation), and [`World::net`] loads those answers into the scripted [`Net`] of
//! `tests/dnssec_common/net.rs`, which drives a [`dnskit::dnssec::Validator`] on virtual time.
//!
//! What it signs with: ECDSA P-256 (13), ECDSA P-384 (14), Ed25519 (15) and Ed448 (16). `cryptokit` at the pinned
//! revision signs all four with the features the crate already has. It cannot make an RSA key there (the revision has
//! no key generation), so there is no RSA zone here; the captures cover RSA.
//!
//! ECDSA nonces come from the same PRNG, seeded by the key and the data: that is fine for a test and wrong for
//! anything else.
//!
//! This is test code. The serving logic follows RFC 4035 3.1, RFC 5155 7.2 and RFC 6672 for what a server returns, and
//! is deliberately simple: no glue, no compression choices, no UDP truncation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use cryptokit::{ecdsa, ed448, ed25519, p256, p384, sha2};
use dnskit::dnssec::denial::{base32hex_encode, nsec3_hash};
use dnskit::dnssec::{
    Dnskey, Ds, Rrsig, TrustAnchors, Validated, ValidationError, Validator, ds_digest, signed_data,
    types,
};
use dnskit::wire::{
    Class, Edns, Header, Message, Name, Question, Rcode, Rdata, Record, Soa, Ttl, Type,
};

use super::net::Net;
use super::{rrsig_rdata, unknown};

/// The Unix time every signed zone is built around: 2026-12-19T14:50:00Z, the capture time. A zone is valid from a day
/// before to thirty days after it unless its builder says otherwise.
pub const SIGN_NOW: u32 = 1_797_691_800;

/// One day in seconds.
pub const DAY: u32 = 86_400;

/// DNAME, RFC 6672.
pub const DNAME: Type = Type(39);

// ---------------------------------------------------------------------------------------------------------------
// Names

/// A name as a map key: the lowercase labels, rightmost first. Lexicographic order of that is canonical order
/// (RFC 4034 6.1).
type Key = Vec<Vec<u8>>;

fn key(n: &Name) -> Key {
    let mut v: Vec<Vec<u8>> = n.labels().map(<[u8]>::to_ascii_lowercase).collect();
    v.reverse();
    v
}

/// The number of labels, the root not counted.
pub fn nlabels(n: &Name) -> usize {
    n.labels().count()
}

/// Whether the leftmost label is `*`.
pub fn is_wild(n: &Name) -> bool {
    n.labels().next() == Some(b"*".as_slice())
}

/// `n` without its leftmost label.
pub fn parent(n: &Name) -> Name {
    Name::from_labels(n.labels().skip(1)).expect("parent")
}

/// The rightmost `keep` labels of `n`.
pub fn suffix(n: &Name, keep: usize) -> Name {
    Name::from_labels(n.labels().skip(nlabels(n) - keep)).expect("suffix")
}

/// Whether `n` is `zone` or below it.
pub fn under(n: &Name, zone: &Name) -> bool {
    let (a, z) = (nlabels(n), nlabels(zone));
    a >= z
        && n.labels()
            .skip(a - z)
            .zip(zone.labels())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

fn strictly_under(n: &Name, zone: &Name) -> bool {
    nlabels(n) > nlabels(zone) && under(n, zone)
}

/// `label.parent`.
pub fn child(label: &[u8], parent: &Name) -> Name {
    Name::from_labels(std::iter::once(label).chain(parent.labels())).expect("child name")
}

fn n(s: &str) -> Name {
    Name::from_dotted(s).expect("name")
}

fn rec(owner: &Name, ttl: u32, rdata: Rdata) -> Record {
    Record {
        name: owner.clone(),
        class: Class::IN,
        ttl: Ttl::from_wire(ttl),
        rdata,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The PRNG and the keys

/// `SplitMix64`: a PRNG for test keys. Deterministic, not secret, not for anything else.
#[derive(Debug, Clone)]
pub struct Prng(u64);

impl Prng {
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

/// The algorithms the signer can sign with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// ECDSAP256SHA256, 13.
    EcdsaP256,
    /// ECDSAP384SHA384, 14.
    EcdsaP384,
    /// ED25519, 15.
    Ed25519,
    /// ED448, 16.
    Ed448,
}

impl Alg {
    pub const fn number(self) -> u8 {
        match self {
            Self::EcdsaP256 => 13,
            Self::EcdsaP384 => 14,
            Self::Ed25519 => 15,
            Self::Ed448 => 16,
        }
    }
}

enum Secret {
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    Ed25519(ed25519::SecretKey),
    Ed448(ed448::SecretKey),
}

/// A key pair: the private key and the DNSKEY that is its public half.
pub struct SigningKey {
    pub alg: Alg,
    pub dnskey: Dnskey,
    secret: Secret,
    seed: u64,
}

impl SigningKey {
    /// The key for `seed`, with the DNSKEY flags `flags` (256 for a ZSK, 257 for a KSK).
    pub fn generate(alg: Alg, flags: u16, seed: u64) -> Self {
        let mut prng = Prng::new(seed.wrapping_mul(0x0100_0000_01B3) ^ u64::from(alg.number()));
        let (secret, public_key) = match alg {
            Alg::EcdsaP256 => {
                let sk = loop {
                    let octets: [u8; 32] = prng.bytes();
                    if let Ok(sk) = p256::SecretKey::from_random_octets(&octets) {
                        break sk;
                    }
                };
                let public = sk.public_key().to_xy().to_vec();
                (Secret::P256(sk), public)
            }
            Alg::EcdsaP384 => {
                let sk = loop {
                    let octets: [u8; 48] = prng.bytes();
                    if let Ok(sk) = p384::SecretKey::from_random_octets(&octets) {
                        break sk;
                    }
                };
                let public = sk.public_key().to_xy().to_vec();
                (Secret::P384(sk), public)
            }
            Alg::Ed25519 => {
                let sk = ed25519::SecretKey::from_seed(prng.bytes());
                let public = sk.public_key().to_vec();
                (Secret::Ed25519(sk), public)
            }
            Alg::Ed448 => {
                let sk = ed448::SecretKey::from_seed(prng.bytes());
                let public = sk.public_key().to_vec();
                (Secret::Ed448(sk), public)
            }
        };
        Self {
            alg,
            dnskey: Dnskey {
                flags,
                protocol: 3,
                algorithm: alg.number(),
                public_key,
            },
            secret,
            seed,
        }
    }

    pub fn key_tag(&self) -> u16 {
        self.dnskey.key_tag()
    }

    /// The signature of `data` in the DNSSEC wire form of the algorithm (RFC 6605 4, RFC 8080 4).
    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        match &self.secret {
            Secret::P256(sk) => {
                let digest = sha2::sha256(data);
                let mut prng = self.nonces(&digest);
                loop {
                    let k: [u8; 32] = prng.bytes();
                    if let Ok(sig) = ecdsa::p256::sign_with_nonce(sk, &digest, &k) {
                        return sig.to_vec();
                    }
                }
            }
            Secret::P384(sk) => {
                let digest = sha2::sha384(data);
                let mut prng = self.nonces(&digest);
                loop {
                    let k: [u8; 48] = prng.bytes();
                    if let Ok(sig) = ecdsa::p384::sign_with_nonce(sk, &digest, &k) {
                        return sig.to_vec();
                    }
                }
            }
            Secret::Ed25519(sk) => sk.sign(data).to_vec(),
            Secret::Ed448(sk) => sk.sign(data).to_vec(),
        }
    }

    fn nonces(&self, digest: &[u8]) -> Prng {
        let mut folded = self.seed;
        for chunk in digest.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            folded ^= u64::from_le_bytes(word);
        }
        Prng::new(folded)
    }
}

/// A DNSKEY with the algorithm, flags and key tag of `target` and other key bytes: the second key of a key tag
/// collision (RFC 4034 appendix B). It is not a valid key, which does not matter: a validator has to try it.
pub fn collide(target: &Dnskey, seed: u64) -> Dnskey {
    let mut decoy = target.clone();
    let mut prng = Prng::new(seed);
    prng.fill(&mut decoy.public_key);
    let end = decoy.public_key.len();
    for tail in 0..=u16::MAX {
        decoy.public_key[end - 2..].copy_from_slice(&tail.to_be_bytes());
        if decoy.key_tag() == target.key_tag() && decoy.public_key != target.public_key {
            return decoy;
        }
    }
    panic!("no key tag collision found");
}

// ---------------------------------------------------------------------------------------------------------------
// Wire forms of the DNSSEC RDATA the crate only parses

/// The type bit maps of RFC 4034 4.1.2.
pub fn type_bitmap(types_present: &[Type]) -> Vec<u8> {
    let codes: BTreeSet<u16> = types_present.iter().map(|t| t.0).collect();
    let mut out = Vec::new();
    for window in 0..=255u16 {
        let mut map = [0u8; 32];
        let mut used = 0;
        for &code in codes.iter().filter(|c| **c >> 8 == window) {
            let low = usize::from(code & 0xff);
            map[low / 8] |= 0x80 >> (low % 8);
            used = used.max(low / 8 + 1);
        }
        if used > 0 {
            out.push(u8::try_from(window).expect("window"));
            out.push(u8::try_from(used).expect("length"));
            out.extend_from_slice(&map[..used]);
        }
    }
    out
}

fn nsec_rdata(next: &Name, present: &[Type]) -> Vec<u8> {
    let mut v = next.as_wire().to_vec();
    v.extend(type_bitmap(present));
    v
}

fn nsec3_params(flags: u8, iterations: u16, salt: &[u8]) -> Vec<u8> {
    let mut v = vec![1, flags];
    v.extend_from_slice(&iterations.to_be_bytes());
    v.push(u8::try_from(salt.len()).expect("salt length"));
    v.extend_from_slice(salt);
    v
}

fn nsec3_rdata(flags: u8, iterations: u16, salt: &[u8], next: &[u8], present: &[Type]) -> Vec<u8> {
    let mut v = nsec3_params(flags, iterations, salt);
    v.push(u8::try_from(next.len()).expect("hash length"));
    v.extend_from_slice(next);
    v.extend(type_bitmap(present));
    v
}

// ---------------------------------------------------------------------------------------------------------------
// The zone

/// How a zone proves what is not in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chain {
    /// An NSEC chain (RFC 4034 4).
    Nsec,
    /// An NSEC3 chain (RFC 5155): hash algorithm 1, these iterations and this salt, and Opt-Out when asked.
    Nsec3 {
        iterations: u16,
        salt: Vec<u8>,
        opt_out: bool,
    },
}

impl Chain {
    /// NSEC3 with no Opt-Out.
    pub fn nsec3(iterations: u16, salt: &[u8]) -> Self {
        Self::Nsec3 {
            iterations,
            salt: salt.to_vec(),
            opt_out: false,
        }
    }

    /// NSEC3 with the Opt-Out flag on every record and no records for insecure delegations.
    pub fn nsec3_opt_out(iterations: u16, salt: &[u8]) -> Self {
        Self::Nsec3 {
            iterations,
            salt: salt.to_vec(),
            opt_out: true,
        }
    }
}

/// An RRset and the RRSIGs over it.
#[derive(Debug, Clone)]
pub struct RrSet {
    pub owner: Name,
    pub rtype: Type,
    pub records: Vec<Record>,
    pub sigs: Vec<Record>,
}

/// One record of the chain: the name it describes, its owner (the name, or its hash under the apex), the hash for
/// NSEC3, and the record with its RRSIG.
#[derive(Debug, Clone)]
pub struct Link {
    pub name: Name,
    pub hash: Vec<u8>,
    pub set: RrSet,
}

/// What an RRSIG says about itself.
#[derive(Debug, Clone)]
pub struct SignOpts {
    pub inception: u32,
    pub expiration: u32,
    /// The Original TTL, or the RRset's own TTL.
    pub original_ttl: Option<u32>,
    /// The Labels field, or the owner's label count not counting a leading `*`.
    pub labels: Option<u8>,
    /// The signer's name, or the zone's apex.
    pub signer: Option<Name>,
    /// Sign with the KSK, not the ZSK.
    pub ksk: bool,
}

impl SignOpts {
    pub const fn new(inception: u32, expiration: u32) -> Self {
        Self {
            inception,
            expiration,
            original_ttl: None,
            labels: None,
            signer: None,
            ksk: false,
        }
    }
}

/// A zone, signed or not, with the records it serves.
pub struct Zone {
    pub apex: Name,
    pub chain_kind: Chain,
    pub ttl: u32,
    pub ksk: Option<SigningKey>,
    pub zsk: Option<SigningKey>,
    pub sets: BTreeMap<(Key, u16), RrSet>,
    pub chain: Vec<Link>,
    /// Every name that exists: the owners and the empty non-terminals between them and the apex.
    names: BTreeMap<Key, Name>,
    data: (u32, u32),
}

/// The signed side of a zone is built from this.
pub struct ZoneBuilder {
    apex: Name,
    alg: Option<Alg>,
    seed: u64,
    chain: Chain,
    ttl: u32,
    data: (u32, u32),
    keys: (u32, u32),
    original_ttl: Option<u32>,
    decoys: bool,
    revoked: (bool, bool),
    soa_minimum: Option<u32>,
    records: Vec<Record>,
}

/// The REVOKE flag of a DNSKEY (RFC 5011 7: bit 8, 0x0080).
pub const REVOKE: u16 = 0x0080;

impl ZoneBuilder {
    /// A signed zone.
    pub fn new(apex: &str, alg: Alg, seed: u64) -> Self {
        let valid = (SIGN_NOW - DAY, SIGN_NOW + 30 * DAY);
        Self {
            apex: n(apex),
            alg: Some(alg),
            seed,
            chain: Chain::Nsec,
            ttl: 3600,
            data: valid,
            keys: valid,
            original_ttl: None,
            decoys: false,
            revoked: (false, false),
            soa_minimum: None,
            records: Vec::new(),
        }
    }

    /// A zone with no DNSSEC records at all.
    pub fn unsigned(apex: &str) -> Self {
        let mut b = Self::new(apex, Alg::Ed25519, 0);
        b.alg = None;
        b
    }

    #[must_use]
    pub fn chain(mut self, chain: Chain) -> Self {
        self.chain = chain;
        self
    }

    #[must_use]
    pub const fn ttl(mut self, ttl: u32) -> Self {
        self.ttl = ttl;
        self
    }

    /// The MINIMUM field of the SOA the zone makes for itself, which is its TTL unless set here (RFC 2308 3: the
    /// negative caching TTL is the lesser of it and the SOA's TTL).
    #[must_use]
    pub const fn soa_minimum(mut self, minimum: u32) -> Self {
        self.soa_minimum = Some(minimum);
        self
    }

    /// The validity of the RRSIGs over everything but the DNSKEY RRset.
    #[must_use]
    pub const fn data_validity(mut self, inception: u32, expiration: u32) -> Self {
        self.data = (inception, expiration);
        self
    }

    /// The validity of the RRSIG over the DNSKEY RRset.
    #[must_use]
    pub const fn key_validity(mut self, inception: u32, expiration: u32) -> Self {
        self.keys = (inception, expiration);
        self
    }

    /// Sign the data RRsets (not the DNSKEY RRset, not the chain) with this Original TTL.
    #[must_use]
    pub const fn original_ttl(mut self, ttl: u32) -> Self {
        self.original_ttl = Some(ttl);
        self
    }

    /// Put a second DNSKEY with the key tag of each real key into the DNSKEY RRset, ahead of the real one.
    #[must_use]
    pub const fn decoy_keys(mut self) -> Self {
        self.decoys = true;
        self
    }

    /// Set the REVOKE flag on the KSK, the ZSK or both before they sign and before the DS is made, so the DNSKEY
    /// RRset, every signature and `Zone::ds` are those of the revoked keys (RFC 5011 2.1).
    #[must_use]
    pub const fn revoked(mut self, ksk: bool, zsk: bool) -> Self {
        self.revoked = (ksk, zsk);
        self
    }

    #[must_use]
    pub fn add(mut self, owner: &str, rdata: Rdata) -> Self {
        let ttl = self.ttl;
        self.records.push(rec(&n(owner), ttl, rdata));
        self
    }

    #[must_use]
    pub fn a(self, owner: &str, addr: [u8; 4]) -> Self {
        self.add(owner, Rdata::A(Ipv4Addr::from(addr)))
    }

    #[must_use]
    pub fn txt(self, owner: &str, text: &str) -> Self {
        self.add(owner, Rdata::Txt(vec![text.as_bytes().to_vec()]))
    }

    #[must_use]
    pub fn cname(self, owner: &str, target: &str) -> Self {
        self.add(owner, Rdata::Cname(n(target)))
    }

    #[must_use]
    pub fn dname(self, owner: &str, target: &str) -> Self {
        let name = n(target);
        self.add(owner, unknown(DNAME, name.as_wire().to_vec()))
    }

    /// A delegation to `child`: its NS, and its DS (digest type 2) when the child is signed.
    #[must_use]
    pub fn delegate(self, zone: &Zone) -> Self {
        let owner = zone.apex.to_string();
        let this = self.delegate_insecure(&owner);
        match zone.ds(2) {
            Some(ds) => this.ds(&owner, &ds),
            None => this,
        }
    }

    /// A delegation with no DS.
    #[must_use]
    pub fn delegate_insecure(self, owner: &str) -> Self {
        let target = child(b"ns", &n(owner));
        self.add(owner, Rdata::Ns(target))
    }

    /// A DS record at `owner`.
    #[must_use]
    pub fn ds(self, owner: &str, ds: &Ds) -> Self {
        let mut data = ds.key_tag.to_be_bytes().to_vec();
        data.push(ds.algorithm);
        data.push(ds.digest_type);
        data.extend_from_slice(&ds.digest);
        self.add(owner, unknown(types::DS, data))
    }

    /// Sign and chain.
    pub fn build(self) -> Zone {
        Zone::build(self)
    }
}

fn soa_record(apex: &Name, ttl: u32, minimum: u32) -> Record {
    rec(
        apex,
        ttl,
        Rdata::Soa(Soa {
            mname: child(b"ns", apex),
            rname: child(b"hostmaster", apex),
            serial: 2_026_121_901,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum,
        }),
    )
}

fn insert(sets: &mut BTreeMap<(Key, u16), RrSet>, record: Record) {
    sets.entry((key(&record.name), record.rtype().0))
        .or_insert_with(|| RrSet {
            owner: record.name.clone(),
            rtype: record.rtype(),
            records: Vec::new(),
            sigs: Vec::new(),
        })
        .records
        .push(record);
}

impl Zone {
    fn build(b: ZoneBuilder) -> Self {
        let ZoneBuilder {
            apex,
            alg,
            seed,
            chain,
            ttl,
            data,
            keys,
            original_ttl,
            decoys,
            revoked,
            soa_minimum,
            records,
        } = b;
        let mut sets = BTreeMap::new();
        for r in records {
            insert(&mut sets, r);
        }
        if !sets.contains_key(&(key(&apex), Type::SOA.0)) {
            insert(
                &mut sets,
                soa_record(&apex, ttl, soa_minimum.unwrap_or(ttl)),
            );
        }
        if !sets.contains_key(&(key(&apex), Type::NS.0)) {
            insert(&mut sets, rec(&apex, ttl, Rdata::Ns(child(b"ns", &apex))));
        }
        let (ksk, zsk) = match alg {
            Some(alg) => (
                Some(SigningKey::generate(
                    alg,
                    if revoked.0 { 0x0101 | REVOKE } else { 0x0101 },
                    seed.wrapping_mul(2),
                )),
                Some(SigningKey::generate(
                    alg,
                    if revoked.1 { 0x0100 | REVOKE } else { 0x0100 },
                    seed.wrapping_mul(2) + 1,
                )),
            ),
            None => (None, None),
        };
        // Names below a delegation are not this zone's.
        let cuts: Vec<Name> = sets
            .values()
            .filter(|s| s.rtype == Type::NS && s.owner != apex)
            .map(|s| s.owner.clone())
            .collect();
        sets.retain(|_, s| !cuts.iter().any(|c| strictly_under(&s.owner, c)));
        let mut zone = Self {
            apex,
            chain_kind: chain,
            ttl,
            ksk,
            zsk,
            sets,
            chain: Vec::new(),
            names: BTreeMap::new(),
            data,
        };
        if zone.ksk.is_some() {
            zone.add_dnskeys(decoys, seed);
            zone.add_nsec3param();
        }
        zone.index_names();
        if zone.ksk.is_some() {
            zone.build_chain();
            zone.sign_all(original_ttl, keys);
        }
        zone
    }

    fn add_dnskeys(&mut self, decoys: bool, seed: u64) {
        let mut list: Vec<Dnskey> = Vec::new();
        let real: Vec<Dnskey> = [&self.zsk, &self.ksk]
            .into_iter()
            .flatten()
            .map(|k| k.dnskey.clone())
            .collect();
        for (i, key) in real.iter().enumerate() {
            if decoys {
                list.push(collide(
                    key,
                    seed.wrapping_add(u64::try_from(i).expect("small") + 1),
                ));
            }
            list.push(key.clone());
        }
        for k in list {
            insert(
                &mut self.sets,
                rec(&self.apex, self.ttl, unknown(types::DNSKEY, k.to_rdata())),
            );
        }
    }

    fn add_nsec3param(&mut self) {
        if let Chain::Nsec3 {
            iterations, salt, ..
        } = &self.chain_kind
        {
            let data = nsec3_params(0, *iterations, salt);
            insert(
                &mut self.sets,
                rec(&self.apex, self.ttl, unknown(types::NSEC3PARAM, data)),
            );
        }
    }

    fn index_names(&mut self) {
        self.names.clear();
        let owners: Vec<Name> = self.sets.values().map(|s| s.owner.clone()).collect();
        for owner in owners {
            let mut at = owner;
            loop {
                self.names.insert(key(&at), at.clone());
                if at == self.apex {
                    break;
                }
                at = parent(&at);
            }
        }
    }

    /// Delegation points: names with an NS RRset, the apex not counted.
    pub fn cuts(&self) -> Vec<Name> {
        self.sets
            .values()
            .filter(|s| s.rtype == Type::NS && s.owner != self.apex)
            .map(|s| s.owner.clone())
            .collect()
    }

    fn has_ds(&self, owner: &Name) -> bool {
        self.get(owner, types::DS).is_some()
    }

    fn insecure_cut(&self, name: &Name) -> bool {
        *name != self.apex && self.get(name, Type::NS).is_some() && !self.has_ds(name)
    }

    pub fn get(&self, owner: &Name, rtype: Type) -> Option<&RrSet> {
        self.sets.get(&(key(owner), rtype.0))
    }

    fn sets_at(&self, owner: &Name) -> Vec<&RrSet> {
        let k = key(owner);
        self.sets
            .range((k.clone(), 0)..=(k, u16::MAX))
            .map(|(_, s)| s)
            .collect()
    }

    /// The records of `rtype` at `owner`, without their signatures.
    pub fn records(&self, owner: &str, rtype: Type) -> Vec<Record> {
        self.get(&n(owner), rtype)
            .map(|s| s.records.clone())
            .unwrap_or_default()
    }

    pub fn exists(&self, name: &Name) -> bool {
        self.names.contains_key(&key(name))
    }

    pub fn ksk_dnskey(&self) -> Dnskey {
        self.ksk.as_ref().expect("a signed zone").dnskey.clone()
    }

    pub fn zsk_dnskey(&self) -> Dnskey {
        self.zsk.as_ref().expect("a signed zone").dnskey.clone()
    }

    /// The DS of the KSK, or `None` for an unsigned zone.
    pub fn ds(&self, digest_type: u8) -> Option<Ds> {
        let ksk = self.ksk.as_ref()?;
        Some(Ds {
            key_tag: ksk.key_tag(),
            algorithm: ksk.alg.number(),
            digest_type,
            digest: ds_digest(&self.apex, &ksk.dnskey, digest_type)?,
        })
    }

    // -----------------------------------------------------------------------------------------------------------
    // Signing

    /// An RRSIG record over `records` (one RRset at one owner).
    pub fn sign(&self, records: &[Record], opts: &SignOpts) -> Record {
        let key = if opts.ksk {
            self.ksk.as_ref()
        } else {
            self.zsk.as_ref()
        }
        .expect("a signed zone");
        let first = &records[0];
        let labels = opts.labels.unwrap_or_else(|| {
            let count = nlabels(&first.name) - usize::from(is_wild(&first.name));
            u8::try_from(count).expect("labels")
        });
        let mut sig = Rrsig {
            type_covered: first.rtype(),
            algorithm: key.alg.number(),
            labels,
            original_ttl: opts.original_ttl.unwrap_or_else(|| first.ttl.get()),
            expiration: opts.expiration,
            inception: opts.inception,
            key_tag: key.key_tag(),
            signer: opts.signer.clone().unwrap_or_else(|| self.apex.clone()),
            signature: Vec::new(),
        };
        let data = signed_data(&sig, records).expect("canonical form");
        sig.signature = key.sign(&data);
        rec(
            &first.name,
            first.ttl.get(),
            unknown(types::RRSIG, rrsig_rdata(&sig)),
        )
    }

    fn sign_all(&mut self, original_ttl: Option<u32>, keys: (u32, u32)) {
        let data = self.data;
        let mut signed: Vec<((Key, u16), Record)> = Vec::new();
        for (k, set) in &self.sets {
            // The NS RRset of a delegation is the parent's glue, not its data (RFC 4035 2.2).
            if set.rtype == Type::NS && set.owner != self.apex {
                continue;
            }
            let opts = if set.rtype == types::DNSKEY {
                SignOpts {
                    ksk: true,
                    ..SignOpts::new(keys.0, keys.1)
                }
            } else {
                SignOpts {
                    original_ttl,
                    ..SignOpts::new(data.0, data.1)
                }
            };
            signed.push((k.clone(), self.sign(&set.records, &opts)));
        }
        for (k, sig) in signed {
            if let Some(set) = self.sets.get_mut(&k) {
                set.sigs.push(sig);
            }
        }
        let mut chain = std::mem::take(&mut self.chain);
        for link in &mut chain {
            link.set.sigs = vec![self.sign(&link.set.records, &SignOpts::new(data.0, data.1))];
        }
        self.chain = chain;
    }

    // -----------------------------------------------------------------------------------------------------------
    // The chain

    fn types_at(&self, name: &Name) -> Vec<Type> {
        let mut present: Vec<Type> = self.sets_at(name).iter().map(|s| s.rtype).collect();
        if !present.is_empty() && !self.insecure_cut(name) {
            present.push(types::RRSIG);
        }
        present
    }

    fn build_chain(&mut self) {
        let chain = match self.chain_kind.clone() {
            Chain::Nsec => self.nsec_chain(),
            Chain::Nsec3 {
                iterations,
                salt,
                opt_out,
            } => self.nsec3_chain(iterations, &salt, opt_out),
        };
        self.chain = chain;
    }

    fn nsec_chain(&self) -> Vec<Link> {
        let owners: BTreeMap<Key, Name> = self
            .sets
            .values()
            .map(|s| (key(&s.owner), s.owner.clone()))
            .collect();
        let owners: Vec<Name> = owners.into_values().collect();
        owners
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let next = owners.get(i + 1).unwrap_or(&self.apex);
                let mut present = self.types_at(name);
                // An NSEC is signed, so a name that holds nothing signed still has the RRSIG bit (RFC 4035 2.3).
                if !present.contains(&types::RRSIG) {
                    present.push(types::RRSIG);
                }
                present.push(types::NSEC);
                let record = rec(
                    name,
                    self.ttl,
                    unknown(types::NSEC, nsec_rdata(next, &present)),
                );
                Link {
                    name: name.clone(),
                    hash: Vec::new(),
                    set: RrSet {
                        owner: name.clone(),
                        rtype: types::NSEC,
                        records: vec![record],
                        sigs: Vec::new(),
                    },
                }
            })
            .collect()
    }

    fn nsec3_chain(&self, iterations: u16, salt: &[u8], opt_out: bool) -> Vec<Link> {
        let flags = u8::from(opt_out);
        let mut hashed: Vec<(Vec<u8>, Name, Vec<Type>)> = self
            .names
            .values()
            .filter(|name| !(opt_out && self.insecure_cut(name)))
            .map(|name| {
                let hash = nsec3_hash(name, 1, iterations, salt)
                    .expect("SHA-1")
                    .to_vec();
                (hash, name.clone(), self.types_at(name))
            })
            .collect();
        hashed.sort_by(|a, b| a.0.cmp(&b.0));
        (0..hashed.len())
            .map(|i| {
                let (hash, name, present) = &hashed[i];
                let next = &hashed[(i + 1) % hashed.len()].0;
                let owner = child(base32hex_encode(hash).as_bytes(), &self.apex);
                let record = rec(
                    &owner,
                    self.ttl,
                    unknown(
                        types::NSEC3,
                        nsec3_rdata(flags, iterations, salt, next, present),
                    ),
                );
                Link {
                    name: name.clone(),
                    hash: hash.clone(),
                    set: RrSet {
                        owner,
                        rtype: types::NSEC3,
                        records: vec![record],
                        sigs: Vec::new(),
                    },
                }
            })
            .collect()
    }

    fn hash(&self, name: &Name) -> Vec<u8> {
        match &self.chain_kind {
            Chain::Nsec3 {
                iterations, salt, ..
            } => nsec3_hash(name, 1, *iterations, salt)
                .expect("SHA-1")
                .to_vec(),
            Chain::Nsec => Vec::new(),
        }
    }

    /// The link that describes `name`, if there is one.
    fn link_matching(&self, name: &Name) -> Option<&Link> {
        match self.chain_kind {
            Chain::Nsec => self.chain.iter().find(|l| l.name == *name),
            Chain::Nsec3 { .. } => {
                let h = self.hash(name);
                self.chain.iter().find(|l| l.hash == h)
            }
        }
    }

    /// The link whose span covers `name` (which has no link of its own).
    fn link_covering(&self, name: &Name) -> &Link {
        match self.chain_kind {
            Chain::Nsec => self
                .chain
                .iter()
                .rev()
                .find(|l| key(&l.name) < key(name))
                .unwrap_or_else(|| self.chain.last().expect("a chain")),
            Chain::Nsec3 { .. } => {
                let h = self.hash(name);
                self.chain
                    .iter()
                    .rev()
                    .find(|l| l.hash < h)
                    .unwrap_or_else(|| self.chain.last().expect("a chain"))
            }
        }
    }

    // -----------------------------------------------------------------------------------------------------------
    // Answers

    fn closest_encloser(&self, qname: &Name) -> Name {
        (nlabels(&self.apex)..nlabels(qname))
            .rev()
            .map(|keep| suffix(qname, keep))
            .find(|c| self.exists(c))
            .unwrap_or_else(|| self.apex.clone())
    }

    /// The deepest delegation at or above `qname`.
    fn cut_of(&self, qname: &Name) -> Option<Name> {
        self.cuts()
            .into_iter()
            .filter(|c| under(qname, c))
            .max_by_key(nlabels)
    }

    /// The nearest DNAME above `qname`.
    fn dname_of(&self, qname: &Name) -> Option<&RrSet> {
        self.sets
            .values()
            .filter(|s| s.rtype == DNAME && strictly_under(qname, &s.owner))
            .max_by_key(|s| nlabels(&s.owner))
    }

    /// What the zone's server answers to `qtype` at `qname`, which must be in the zone (or, for a DS, at a
    /// delegation of it).
    pub fn answer(&self, qname: &Name, qtype: Type) -> Message {
        let mut m = reply(qname, qtype);
        if let Some(cut) = self.cut_of(qname) {
            if cut == *qname && qtype == types::DS {
                self.ds_answer(&mut m, &cut);
            } else {
                m.header.aa = false;
                self.referral(&mut m, &cut);
            }
            return m;
        }
        if let Some(d) = self.dname_of(qname) {
            Self::dname_answer(&mut m, d, qname);
        } else if self.exists(qname) {
            self.existing(&mut m, qname, qtype);
        } else {
            self.missing(&mut m, qname, qtype);
        }
        m
    }

    fn existing(&self, m: &mut Message, qname: &Name, qtype: Type) {
        if qtype == Type::ANY {
            let sets = self.sets_at(qname);
            for set in &sets {
                add_set(&mut m.answers, set, qname);
            }
            if sets.is_empty() {
                self.nodata(m, qname);
            }
        } else if let Some(set) = self.get(qname, qtype) {
            add_set(&mut m.answers, set, qname);
        } else if let Some(set) = self.get(qname, Type::CNAME) {
            add_set(&mut m.answers, set, qname);
        } else {
            self.nodata(m, qname);
        }
    }

    fn missing(&self, m: &mut Message, qname: &Name, qtype: Type) {
        let ce = self.closest_encloser(qname);
        let wild = child(b"*", &ce);
        if self.exists(&wild) {
            let found = if qtype == Type::ANY {
                None
            } else {
                self.get(&wild, qtype)
                    .or_else(|| self.get(&wild, Type::CNAME))
            };
            if let Some(set) = found {
                add_set(&mut m.answers, set, qname);
                self.include_cover_next_closer(m, qname, &ce);
            } else {
                self.wildcard_nodata(m, qname, &ce);
            }
        } else {
            m.header.rcode = Rcode::NXDOMAIN;
            self.nxdomain(m, qname, &ce);
        }
    }

    fn dname_answer(m: &mut Message, d: &RrSet, qname: &Name) {
        add_set(&mut m.answers, d, &d.owner);
        let Some(Rdata::Unknown { data, .. }) = d.records.first().map(|r| &r.rdata) else {
            panic!("a DNAME");
        };
        let (target, _) = Name::decode(data, 0, data.len()).expect("DNAME target");
        let keep = nlabels(qname) - nlabels(&d.owner);
        let head: Vec<&[u8]> = qname.labels().take(keep).collect();
        let synth =
            Name::from_labels(head.into_iter().chain(target.labels())).expect("synthesised");
        m.answers
            .push(rec(qname, d.records[0].ttl.get(), Rdata::Cname(synth)));
    }

    fn referral(&self, m: &mut Message, cut: &Name) {
        if let Some(ns) = self.get(cut, Type::NS) {
            m.authority.extend(ns.records.clone());
        }
        if let Some(ds) = self.get(cut, types::DS) {
            add_set(&mut m.authority, ds, cut);
        } else if self.ksk.is_some() {
            self.no_ds_proof(m, cut);
        }
    }

    fn ds_answer(&self, m: &mut Message, cut: &Name) {
        if let Some(ds) = self.get(cut, types::DS) {
            add_set(&mut m.answers, ds, cut);
        } else {
            self.add_soa(m);
            if self.ksk.is_some() {
                self.no_ds_proof(m, cut);
            }
        }
    }

    fn add_soa(&self, m: &mut Message) {
        if let Some(soa) = self.get(&self.apex, Type::SOA) {
            add_set(&mut m.authority, soa, &self.apex);
        }
    }

    fn include(m: &mut Message, link: &Link) {
        add_set(&mut m.authority, &link.set, &link.set.owner);
    }

    fn include_match(&self, m: &mut Message, name: &Name) -> bool {
        self.link_matching(name).is_some_and(|l| {
            Self::include(m, l);
            true
        })
    }

    fn include_cover(&self, m: &mut Message, name: &Name) {
        Self::include(m, self.link_covering(name));
    }

    fn include_cover_next_closer(&self, m: &mut Message, qname: &Name, ce: &Name) {
        if self.ksk.is_none() {
            return;
        }
        match self.chain_kind {
            Chain::Nsec => self.include_cover(m, qname),
            Chain::Nsec3 { .. } => {
                let nc = suffix(qname, nlabels(ce) + 1);
                self.include_cover(m, &nc);
            }
        }
    }

    fn nodata(&self, m: &mut Message, qname: &Name) {
        self.add_soa(m);
        if self.ksk.is_none() {
            return;
        }
        if !self.include_match(m, qname) {
            self.include_cover(m, qname);
        }
    }

    fn nxdomain(&self, m: &mut Message, qname: &Name, ce: &Name) {
        self.add_soa(m);
        if self.ksk.is_none() {
            return;
        }
        let wild = child(b"*", ce);
        match self.chain_kind {
            Chain::Nsec => {
                self.include_cover(m, qname);
                self.include_cover(m, &wild);
            }
            Chain::Nsec3 { .. } => {
                self.include_match(m, ce);
                let nc = suffix(qname, nlabels(ce) + 1);
                self.include_cover(m, &nc);
                self.include_cover(m, &wild);
            }
        }
    }

    fn wildcard_nodata(&self, m: &mut Message, qname: &Name, ce: &Name) {
        self.add_soa(m);
        if self.ksk.is_none() {
            return;
        }
        let wild = child(b"*", ce);
        if matches!(self.chain_kind, Chain::Nsec3 { .. }) {
            self.include_match(m, ce);
        }
        self.include_cover_next_closer(m, qname, ce);
        self.include_match(m, &wild);
    }

    /// The proof that there is no DS at the delegation `cut`: its NSEC or NSEC3, or for an Opt-Out zone the closest
    /// provable encloser proof (RFC 5155 7.2.4).
    fn no_ds_proof(&self, m: &mut Message, cut: &Name) {
        if self.include_match(m, cut) {
            return;
        }
        let mut ce = parent(cut);
        while !self.exists(&ce) || self.link_matching(&ce).is_none() {
            ce = parent(&ce);
        }
        self.include_match(m, &ce);
        let nc = suffix(cut, nlabels(&ce) + 1);
        self.include_cover(m, &nc);
    }
}

fn reply(qname: &Name, qtype: Type) -> Message {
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
            name: qname.clone(),
            qtype,
            qclass: Class::IN,
        }],
        answers: Vec::new(),
        authority: Vec::new(),
        additional: vec![edns.to_record()],
    }
}

/// Add the records of `set` and its RRSIGs to `out` under `owner` (the question's name, for a wildcard expansion),
/// unless they are there.
fn add_set(out: &mut Vec<Record>, set: &RrSet, owner: &Name) {
    let present = |out: &[Record]| {
        out.iter()
            .any(|r| r.name == *owner && r.rtype() == set.rtype)
    };
    if present(out) {
        return;
    }
    for r in set.records.iter().chain(&set.sigs) {
        let mut r = r.clone();
        r.name = owner.clone();
        out.push(r);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Several zones

/// The zones of a test, and what their servers answer.
#[derive(Default)]
pub struct World {
    pub zones: Vec<Zone>,
}

impl World {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with(mut self, zone: Zone) -> Self {
        self.zones.push(zone);
        self
    }

    pub fn zone(&self, apex: &str) -> &Zone {
        let apex = n(apex);
        self.zones
            .iter()
            .find(|z| z.apex == apex)
            .expect("a zone of the world")
    }

    /// The answer to a question, or `None` when no zone of the world is for it.
    pub fn respond(&self, qname: &Name, qtype: Type) -> Option<Message> {
        // The DS of a name is held by the zone above it.
        let zone = self
            .zones
            .iter()
            .filter(|z| {
                if qtype == types::DS {
                    strictly_under(qname, &z.apex)
                } else {
                    under(qname, &z.apex)
                }
            })
            .max_by_key(|z| nlabels(&z.apex))?;
        let mut m = zone.answer(qname, qtype);
        m.header.id = 0;
        Some(m)
    }

    /// A scripted network answering every question of the types in `qtypes` for every name in the world, every name
    /// above them, and `extra`.
    pub fn net_for(&self, extra: &[&str], qtypes: &[Type]) -> Net {
        let mut names: BTreeMap<Key, Name> = BTreeMap::new();
        let mut add = |start: Name| {
            let mut at = start;
            loop {
                names.insert(key(&at), at.clone());
                if at.is_root() {
                    break;
                }
                at = parent(&at);
            }
        };
        for z in &self.zones {
            add(z.apex.clone());
            for s in z.sets.values() {
                add(s.owner.clone());
            }
        }
        for e in extra {
            add(n(e));
        }
        let mut net = Net::new();
        for name in names.values() {
            for &qtype in qtypes {
                if let Some(m) = self.respond(name, qtype) {
                    net.put(&m);
                }
            }
        }
        net
    }

    /// [`World::net_for`] with the usual types.
    pub fn net(&self, extra: &[&str]) -> Net {
        self.net_for(
            extra,
            &[
                Type::A,
                Type::AAAA,
                Type::MX,
                Type::TXT,
                Type::NS,
                Type::SOA,
                Type::CNAME,
                Type::ANY,
                types::DS,
                types::DNSKEY,
            ],
        )
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Driving a validator, and tampering with what the network says

/// A DNSKEY trust anchor on the KSK of `zone`.
pub fn anchor_dnskey(zone: &Zone) -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    anchors.push_dnskey(zone.apex.clone(), zone.ksk_dnskey());
    anchors
}

/// A DS trust anchor (digest type 2) for the KSK of `zone`.
pub fn anchor_ds(zone: &Zone) -> TrustAnchors {
    let mut anchors = TrustAnchors::new();
    anchors.push_ds(zone.apex.clone(), zone.ds(2).expect("a signed zone"));
    anchors
}

/// Ask `qname` and `qtype` at Unix time `unix` and run it to its end on virtual time zero.
pub fn ask(
    net: &mut Net,
    v: &mut Validator,
    qname: &str,
    qtype: Type,
    unix: u32,
) -> Result<Validated, ValidationError> {
    let mut validation = v
        .validate(n(qname), qtype, Duration::ZERO, u64::from(unix))
        .expect("a question the validator can ask");
    net.run(v, &mut validation, Duration::ZERO).0
}

/// The message the network keeps for the question.
pub fn message(net: &Net, name: &str, qtype: Type) -> Message {
    Message::decode(&net.answer_for(name, qtype)).expect("a message")
}

/// Change every RRSIG over `covered` in `records`.
pub fn edit_rrsigs(records: &mut [Record], covered: Type, mut f: impl FnMut(&mut Rrsig)) {
    for r in records.iter_mut().filter(|r| r.rtype() == types::RRSIG) {
        if let Ok(mut sig) = Rrsig::from_rdata(&r.rdata) {
            if sig.type_covered == covered {
                f(&mut sig);
                r.rdata = unknown(types::RRSIG, rrsig_rdata(&sig));
            }
        }
    }
}

/// Drop the RRSIGs over `covered` from `records`.
pub fn strip_rrsigs(records: &mut Vec<Record>, covered: Type) {
    records.retain(|r| {
        r.rtype() != types::RRSIG
            || Rrsig::from_rdata(&r.rdata).map_or(true, |s| s.type_covered != covered)
    });
}

/// Replace the RRSIGs over `owner`'s `covered` RRset in `records` with `sig`.
pub fn replace_rrsig(records: &mut Vec<Record>, owner: &Name, covered: Type, sig: Record) {
    records.retain(|r| {
        !(r.rtype() == types::RRSIG
            && r.name == *owner
            && Rrsig::from_rdata(&r.rdata).is_ok_and(|s| s.type_covered == covered))
    });
    records.push(sig);
}
