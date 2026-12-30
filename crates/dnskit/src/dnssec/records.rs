//! The DNSSEC record types, parsed from the opaque RDATA `dnskit` carries them in (RFC 3597).

use crate::wire::{Name, Rdata, Type};

use crate::dnssec::error::ParseError;

/// The record type numbers this crate reads, from the IANA DNS parameters registry.
pub mod types {
    use crate::wire::Type;

    /// DS (RFC 4034 5.1).
    pub const DS: Type = Type(43);
    /// RRSIG (RFC 4034 3).
    pub const RRSIG: Type = Type(46);
    /// NSEC (RFC 4034 4).
    pub const NSEC: Type = Type(47);
    /// DNSKEY (RFC 4034 2).
    pub const DNSKEY: Type = Type(48);
    /// NSEC3 (RFC 5155 3).
    pub const NSEC3: Type = Type(50);
    /// NSEC3PARAM (RFC 5155 4).
    pub const NSEC3PARAM: Type = Type(51);
}

/// A cursor over RDATA octets.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize, field: &'static str) -> Result<&'a [u8], ParseError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or(ParseError::Truncated { field })?;
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self, field: &'static str) -> Result<u8, ParseError> {
        Ok(self.take(1, field)?[0])
    }

    fn u16(&mut self, field: &'static str) -> Result<u16, ParseError> {
        let b = self.take(2, field)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, field: &'static str) -> Result<u32, ParseError> {
        let b = self.take(4, field)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// A domain name written out in full: no compression pointer, no reserved label type.
    fn name(&mut self, field: &'static str) -> Result<Name, ParseError> {
        let start = self.pos;
        let mut pos = start;
        loop {
            let len = *self.buf.get(pos).ok_or(ParseError::Truncated { field })?;
            pos += 1;
            if len == 0 {
                break;
            }
            if len > 63 {
                return Err(ParseError::BadName);
            }
            pos += usize::from(len);
            if pos > self.buf.len() {
                return Err(ParseError::Truncated { field });
            }
        }
        let (name, _) =
            Name::decode(&self.buf[start..pos], 0, pos - start).map_err(|_| ParseError::BadName)?;
        self.pos = pos;
        Ok(name)
    }
}

/// The octets of an opaque `rdata` of type `expected`.
fn opaque(rdata: &Rdata, expected: Type) -> Result<&[u8], ParseError> {
    match rdata {
        Rdata::Unknown { rtype, data } if *rtype == expected => Ok(data),
        other => Err(ParseError::WrongType {
            expected,
            found: other.rtype(),
        }),
    }
}

/// An RRSIG record's RDATA (RFC 4034 3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rrsig {
    /// The type of the RRset this signature covers.
    pub type_covered: Type,
    /// The algorithm number.
    pub algorithm: u8,
    /// The number of labels in the original owner name, not counting the root or a leading `*` (RFC 4034 3.1.3).
    pub labels: u8,
    /// The TTL of the RRset as signed.
    pub original_ttl: u32,
    /// Signature expiration, seconds since the epoch modulo 2^32, compared with [`crate::dnssec::serial_le`] (RFC 4034 3.1.5).
    pub expiration: u32,
    /// Signature inception, as `expiration`.
    pub inception: u32,
    /// The key tag of the DNSKEY that made it.
    pub key_tag: u16,
    /// The name of the zone whose key made it, as received.
    pub signer: Name,
    /// The signature, in the algorithm's own format.
    pub signature: Vec<u8>,
}

impl Rrsig {
    /// Parse the RDATA of an RRSIG record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`] for other RDATA; [`ParseError::Truncated`], [`ParseError::BadName`] or
    /// [`ParseError::EmptySignature`] for a malformed one.
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::RRSIG)?)
    }

    /// Parse the RDATA octets of an RRSIG record.
    ///
    /// # Errors
    /// As [`Rrsig::from_rdata`], without `WrongType`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let type_covered = Type(r.u16("type covered")?);
        let algorithm = r.u8("algorithm")?;
        let labels = r.u8("labels")?;
        let original_ttl = r.u32("original TTL")?;
        let expiration = r.u32("signature expiration")?;
        let inception = r.u32("signature inception")?;
        let key_tag = r.u16("key tag")?;
        let signer = r.name("signer's name")?;
        let signature = r.rest();
        if signature.is_empty() {
            return Err(ParseError::EmptySignature);
        }
        Ok(Self {
            type_covered,
            algorithm,
            labels,
            original_ttl,
            expiration,
            inception,
            key_tag,
            signer,
            signature: signature.to_vec(),
        })
    }
}

/// A DNSKEY record's RDATA (RFC 4034 2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dnskey {
    /// The flags field.
    pub flags: u16,
    /// The protocol field; it must be 3 (RFC 4034 2.1.2).
    pub protocol: u8,
    /// The algorithm number.
    pub algorithm: u8,
    /// The public key, in the algorithm's own format.
    pub public_key: Vec<u8>,
}

impl Dnskey {
    /// Flag bit 7 of RFC 4034 2.1.1 (numbered from the most significant bit): the zone key flag.
    pub const ZONE_KEY: u16 = 0x0100;
    /// Flag bit 15: the secure entry point flag. A hint only (RFC 4034 2.1.1).
    pub const SEP: u16 = 0x0001;
    /// Flag bit 8: the REVOKE flag (RFC 5011 3, 7).
    pub const REVOKE: u16 = 0x0080;

    /// Parse the RDATA of a DNSKEY record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`] for other RDATA; [`ParseError::Truncated`] under four octets.
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::DNSKEY)?)
    }

    /// Parse the RDATA octets of a DNSKEY record.
    ///
    /// # Errors
    /// [`ParseError::Truncated`] under four octets.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let flags = r.u16("flags")?;
        let protocol = r.u8("protocol")?;
        let algorithm = r.u8("algorithm")?;
        Ok(Self {
            flags,
            protocol,
            algorithm,
            public_key: r.rest().to_vec(),
        })
    }

    /// The RDATA in wire form: flags, protocol, algorithm, public key.
    #[must_use]
    pub fn to_rdata(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.public_key.len());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.push(self.protocol);
        out.push(self.algorithm);
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Whether the zone key flag is set.
    #[must_use]
    pub const fn is_zone_key(&self) -> bool {
        self.flags & Self::ZONE_KEY != 0
    }

    /// Whether the REVOKE flag is set. A revoked key must not be used as a trust anchor or for any purpose except to
    /// validate its own revocation (RFC 5011 2.1, 3); this crate does not track revocations and so never uses one.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.flags & Self::REVOKE != 0
    }

    /// Whether the secure entry point flag is set.
    #[must_use]
    pub const fn is_sep(&self) -> bool {
        self.flags & Self::SEP != 0
    }
}

/// A DS record's RDATA (RFC 4034 5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ds {
    /// The key tag of the DNSKEY it names.
    pub key_tag: u16,
    /// The algorithm number of that DNSKEY.
    pub algorithm: u8,
    /// The digest type (RFC 4034 appendix A.2 and the IANA registry).
    pub digest_type: u8,
    /// The digest.
    pub digest: Vec<u8>,
}

/// The length of the digest of a DS digest type this crate knows (RFC 4034 5.1.4, RFC 4509 2, RFC 6605 6.2).
const fn known_digest_len(digest_type: u8) -> Option<usize> {
    match digest_type {
        1 => Some(20),
        2 => Some(32),
        4 => Some(48),
        _ => None,
    }
}

impl Ds {
    /// Parse the RDATA of a DS record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`] for other RDATA; [`ParseError::Truncated`] under four octets;
    /// [`ParseError::BadDigestLength`] when the digest type is SHA-1, SHA-256 or SHA-384 and the digest has another
    /// length. Other digest types keep whatever digest they carry (RFC 6840 5.2).
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::DS)?)
    }

    /// Parse the RDATA octets of a DS record.
    ///
    /// # Errors
    /// As [`Ds::from_rdata`], without `WrongType`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let key_tag = r.u16("key tag")?;
        let algorithm = r.u8("algorithm")?;
        let digest_type = r.u8("digest type")?;
        let digest = r.rest();
        if known_digest_len(digest_type).is_some_and(|n| n != digest.len()) {
            return Err(ParseError::BadDigestLength {
                digest_type,
                len: digest.len(),
            });
        }
        Ok(Self {
            key_tag,
            algorithm,
            digest_type,
            digest: digest.to_vec(),
        })
    }
}

/// The type bit maps of an NSEC or NSEC3 record (RFC 4034 4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeBitmap {
    bytes: Vec<u8>,
}

impl TypeBitmap {
    /// Check the window blocks: increasing window numbers, a bitmap length of 1 to 32 octets that fits. Trailing zero
    /// octets and empty blocks, which RFC 4034 4.1.2 forbids a sender, are tolerated, and the bit for type 0 is
    /// ignored by [`TypeBitmap::contains`] (RFC 5155 3.2.1).
    ///
    /// # Errors
    /// [`ParseError::BadBitmap`] or [`ParseError::Truncated`].
    pub fn parse(bytes: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(bytes);
        let mut last: Option<u8> = None;
        while !r.is_empty() {
            let window = r.u8("window block")?;
            let len = usize::from(r.u8("bitmap length")?);
            if last.is_some_and(|l| window <= l) || !(1..=32).contains(&len) {
                return Err(ParseError::BadBitmap);
            }
            r.take(len, "bitmap")?;
            last = Some(window);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
        })
    }

    /// The bit map as it appeared in the RDATA.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Whether `t` is marked present.
    #[must_use]
    pub fn contains(&self, t: Type) -> bool {
        if t.0 == 0 {
            return false;
        }
        let [window, bit] = t.0.to_be_bytes();
        self.blocks()
            .find(|&(w, _)| w == window)
            .and_then(|(_, map)| map.get(usize::from(bit / 8)).copied())
            .is_some_and(|b| b & (0x80 >> (bit % 8)) != 0)
    }

    /// Every type marked present, in increasing order.
    #[must_use]
    pub fn types(&self) -> Vec<Type> {
        let mut out = Vec::new();
        for (window, map) in self.blocks() {
            for (i, &b) in map.iter().enumerate() {
                for bit in 0..8u8 {
                    if b & (0x80 >> bit) != 0 {
                        let low = u8::try_from(i * 8).unwrap_or(0) + bit;
                        let t = u16::from_be_bytes([window, low]);
                        if t != 0 {
                            out.push(Type(t));
                        }
                    }
                }
            }
        }
        out
    }

    /// The `(window, bitmap)` blocks of bytes already checked by [`TypeBitmap::parse`].
    fn blocks(&self) -> impl Iterator<Item = (u8, &[u8])> {
        let mut rest = self.bytes.as_slice();
        core::iter::from_fn(move || {
            let (&window, tail) = rest.split_first()?;
            let (&len, tail) = tail.split_first()?;
            let (map, tail) = tail.split_at_checked(usize::from(len))?;
            rest = tail;
            Some((window, map))
        })
    }
}

/// An NSEC record's RDATA (RFC 4034 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec {
    /// The next owner name in the zone's canonical order. Its case is kept: it is not lowercased for signing
    /// (RFC 6840 5.1).
    pub next: Name,
    /// The types present at the owner name.
    pub types: TypeBitmap,
}

impl Nsec {
    /// Parse the RDATA of an NSEC record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`], [`ParseError::BadName`], [`ParseError::Truncated`] or [`ParseError::BadBitmap`].
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::NSEC)?)
    }

    /// Parse the RDATA octets of an NSEC record.
    ///
    /// # Errors
    /// As [`Nsec::from_rdata`], without `WrongType`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let next = r.name("next domain name")?;
        let types = TypeBitmap::parse(r.rest())?;
        Ok(Self { next, types })
    }
}

/// An NSEC3 record's RDATA (RFC 5155 3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3 {
    /// The hash algorithm (1 is SHA-1).
    pub hash_algorithm: u8,
    /// The flags; the least significant bit (the IANA registry's bit 7) is Opt-Out.
    pub flags: u8,
    /// The number of extra hash iterations.
    pub iterations: u16,
    /// The salt, 0 to 255 octets.
    pub salt: Vec<u8>,
    /// The next hashed owner name, 1 to 255 octets of binary hash.
    pub next_hashed: Vec<u8>,
    /// The types present at the original owner name.
    pub types: TypeBitmap,
}

impl Nsec3 {
    /// The Opt-Out flag, the least significant bit of the flags (RFC 5155 3.1.2.1).
    pub const OPT_OUT: u8 = 0x01;

    /// Whether the Opt-Out flag is set.
    #[must_use]
    pub const fn opt_out(&self) -> bool {
        self.flags & Self::OPT_OUT != 0
    }

    /// Parse the RDATA of an NSEC3 record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`], [`ParseError::Truncated`], [`ParseError::EmptyHash`] or [`ParseError::BadBitmap`].
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::NSEC3)?)
    }

    /// Parse the RDATA octets of an NSEC3 record.
    ///
    /// # Errors
    /// As [`Nsec3::from_rdata`], without `WrongType`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let hash_algorithm = r.u8("hash algorithm")?;
        let flags = r.u8("flags")?;
        let iterations = r.u16("iterations")?;
        let salt_len = usize::from(r.u8("salt length")?);
        let salt = r.take(salt_len, "salt")?.to_vec();
        let hash_len = usize::from(r.u8("hash length")?);
        if hash_len == 0 {
            return Err(ParseError::EmptyHash);
        }
        let next_hashed = r.take(hash_len, "next hashed owner name")?.to_vec();
        let types = TypeBitmap::parse(r.rest())?;
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
            next_hashed,
            types,
        })
    }
}

/// An NSEC3PARAM record's RDATA (RFC 5155 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nsec3Param {
    /// The hash algorithm (1 is SHA-1).
    pub hash_algorithm: u8,
    /// The flags. A record whose flags are not zero is to be ignored (RFC 5155 4.1.2).
    pub flags: u8,
    /// The number of extra hash iterations.
    pub iterations: u16,
    /// The salt, 0 to 255 octets.
    pub salt: Vec<u8>,
}

impl Nsec3Param {
    /// Parse the RDATA of an NSEC3PARAM record.
    ///
    /// # Errors
    /// [`ParseError::WrongType`], [`ParseError::Truncated`] or [`ParseError::TrailingData`].
    pub fn from_rdata(rdata: &Rdata) -> Result<Self, ParseError> {
        Self::from_bytes(opaque(rdata, types::NSEC3PARAM)?)
    }

    /// Parse the RDATA octets of an NSEC3PARAM record.
    ///
    /// # Errors
    /// As [`Nsec3Param::from_rdata`], without `WrongType`.
    pub fn from_bytes(data: &[u8]) -> Result<Self, ParseError> {
        let mut r = Reader::new(data);
        let hash_algorithm = r.u8("hash algorithm")?;
        let flags = r.u8("flags")?;
        let iterations = r.u16("iterations")?;
        let salt_len = usize::from(r.u8("salt length")?);
        let salt = r.take(salt_len, "salt")?.to_vec();
        if !r.is_empty() {
            return Err(ParseError::TrailingData);
        }
        Ok(Self {
            hash_algorithm,
            flags,
            iterations,
            salt,
        })
    }
}
