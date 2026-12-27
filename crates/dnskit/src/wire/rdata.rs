use std::net::{Ipv4Addr, Ipv6Addr};

use super::name::Compressor;
use super::{Class, Error, Name, OptionCode, Type};

/// A TTL as it travels on the wire: an unsigned 32-bit value (RFC 1035 4.1.3, erratum 2130).
///
/// Decoding keeps any value, including one with the top bit set. [`Ttl::new`] enforces the emission range of
/// 0..=2147483647 (RFC 2181 8). A client following RFC 8767 reads the raw value and clamps it with [`Ttl::capped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Ttl(u32);

impl Ttl {
    /// The largest TTL a sender may emit.
    pub const MAX: u32 = 0x7fff_ffff;

    /// Checked constructor for the emission range.
    ///
    /// # Errors
    /// [`Error::TtlOutOfRange`] for a value with the top bit set.
    pub const fn new(secs: u32) -> Result<Self, Error> {
        if secs > Self::MAX {
            Err(Error::TtlOutOfRange(secs))
        } else {
            Ok(Self(secs))
        }
    }

    /// Any wire value, unchecked.
    #[must_use]
    pub const fn from_wire(raw: u32) -> Self {
        Self(raw)
    }

    /// The raw value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Whether the value is inside the emission range.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 <= Self::MAX
    }

    /// The value, never more than `cap` seconds.
    #[must_use]
    pub const fn capped(self, cap: u32) -> Self {
        if self.0 > cap { Self(cap) } else { self }
    }
}

/// SOA RDATA (RFC 1035 3.3.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soa {
    /// Primary name server.
    pub mname: Name,
    /// Responsible mailbox.
    pub rname: Name,
    /// SERIAL.
    pub serial: u32,
    /// REFRESH.
    pub refresh: u32,
    /// RETRY.
    pub retry: u32,
    /// EXPIRE.
    pub expire: u32,
    /// MINIMUM.
    pub minimum: u32,
}

/// One EDNS option: code and opaque data (RFC 6891 6.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdnsOption {
    /// The option code.
    pub code: OptionCode,
    /// The option data.
    pub data: Vec<u8>,
}

/// Typed RDATA. Types the codec has no structure for are [`Rdata::Unknown`] and are carried bit-exact (RFC 3597),
/// except that for RP, AFSDB, RT, SIG, PX, NXT and NAPTR the names inside are decompressed on receipt (RFC 3597 4),
/// so their octets may differ from the ones received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    /// A, four octets.
    A(Ipv4Addr),
    /// AAAA, sixteen octets (RFC 3596).
    Aaaa(Ipv6Addr),
    /// NS.
    Ns(Name),
    /// CNAME.
    Cname(Name),
    /// PTR.
    Ptr(Name),
    /// MX.
    Mx {
        /// PREFERENCE.
        preference: u16,
        /// EXCHANGE.
        exchange: Name,
    },
    /// SOA.
    Soa(Soa),
    /// TXT: one or more character-strings.
    Txt(Vec<Vec<u8>>),
    /// SRV (RFC 2782). The target is decompressed on receipt and never compressed on output (RFC 3597 4).
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target; the root name means the service is not available.
        target: Name,
    },
    /// TLSA (RFC 6698 2.1).
    Tlsa {
        /// Certificate usage.
        usage: u8,
        /// Selector.
        selector: u8,
        /// Matching type.
        matching: u8,
        /// Certificate association data. It may be empty on the wire; zone text requires some.
        data: Vec<u8>,
    },
    /// The other RFC 1035 types made only of names: MD, MF, MB, MG, MR (one name) and MINFO (two). Compressed like NS.
    Names {
        /// The record type.
        rtype: Type,
        /// The names, in order.
        names: Vec<Name>,
    },
    /// OPT pseudo-record RDATA: the option list.
    Opt(Vec<EdnsOption>),
    /// Anything else, opaque.
    Unknown {
        /// The record type.
        rtype: Type,
        /// The RDATA octets.
        data: Vec<u8>,
    },
}

pub(crate) fn names_arity(t: Type) -> Option<usize> {
    match t {
        Type::MD | Type::MF | Type::MB | Type::MG | Type::MR => Some(1),
        Type::MINFO => Some(2),
        _ => None,
    }
}

/// One field of the RDATA of a type that stays opaque although it holds names.
#[derive(Clone, Copy)]
pub(super) enum Field {
    /// A fixed number of octets.
    Octets(usize),
    /// A domain name, which may arrive compressed.
    Name,
    /// A character-string: a length octet and that many octets (RFC 1035 3.3).
    CharString,
    /// Whatever is left.
    Rest,
}

/// The RDATA layout of each type RFC 3597 4 says a receiver SHOULD decompress and that has no structured variant:
/// RP and AFSDB (RFC 1183), RT (RFC 1183), SIG (RFC 2535 4.1), PX (RFC 2163 4), NXT (RFC 2535 5.2) and NAPTR
/// (RFC 3403 4.1). SRV is on that list too, and is structured.
fn layout(t: Type) -> Option<&'static [Field]> {
    use Field::{CharString, Name, Octets, Rest};
    Some(match t.0 {
        17 => &[Name, Name],
        18 | 21 => &[Octets(2), Name],
        24 => &[Octets(18), Name, Rest],
        26 => &[Octets(2), Name, Name],
        30 => &[Name, Rest],
        35 => &[Octets(4), CharString, CharString, CharString, Name],
        _ => return None,
    })
}

/// The RDATA window `msg[start..end]` of a type with a [`layout`], with every name written out in full. `Ok(None)` for
/// any other type. No sender may compress these names (RFC 3597 4), so the result is what gets sent on.
fn expand(msg: &[u8], start: usize, end: usize, rtype: Type) -> Result<Option<Vec<u8>>, Error> {
    layout(rtype)
        .map(|fields| expand_fields(msg, start, end, rtype, fields))
        .transpose()
}

/// The RDATA window `msg[start..end]`, laid out as `fields`, with every name written out in full.
pub(super) fn expand_fields(
    msg: &[u8],
    start: usize,
    end: usize,
    rtype: Type,
    fields: &[Field],
) -> Result<Vec<u8>, Error> {
    let mismatch = Error::RdataLengthMismatch { rtype: rtype.0 };
    let mut pos = start;
    let mut out = Vec::new();
    for &field in fields {
        let octets = match field {
            Field::Octets(n) => n,
            Field::CharString => {
                let l = usize::from(*msg.get(pos).filter(|_| pos < end).ok_or(mismatch.clone())?);
                l + 1
            }
            Field::Rest => end - pos,
            Field::Name => {
                let (name, next) = Name::decode(msg, pos, end)?;
                pos = next;
                out.extend_from_slice(name.as_wire());
                continue;
            }
        };
        out.extend_from_slice(take(msg, &mut pos, end, octets).map_err(|_| mismatch.clone())?);
    }
    if pos != end {
        return Err(mismatch);
    }
    // A name written out can be longer than the pointer it replaces, and the result still has to fit RDLENGTH.
    // Data that was too long as it came in is left for the caller to size.
    if out.len() > usize::from(u16::MAX) && out.len() > end - start {
        return Err(Error::RdataTooLong);
    }
    Ok(out)
}

/// Whether `data` may be sent or stored as the opaque RDATA of `rtype`: it must be what a decoder hands back, so valid
/// for the type where the codec knows its shape, and free of compression pointers, which mean nothing outside the
/// message they came in (RFC 3597 4).
pub(crate) fn check_opaque(rtype: Type, data: &[u8]) -> Result<(), Error> {
    let canonical = if is_structured(rtype) {
        let mut plain = Vec::new();
        Rdata::decode(data, 0, data.len(), rtype)?.write(&mut plain, None)?;
        Some(plain)
    } else {
        expand(data, 0, data.len(), rtype)?
    };
    if canonical.is_some_and(|c| c != data) {
        return Err(Error::RdataLengthMismatch { rtype: rtype.0 });
    }
    Ok(())
}

/// Types [`Rdata::decode`] turns into a structured variant rather than [`Rdata::Unknown`].
pub(crate) fn is_structured(t: Type) -> bool {
    matches!(
        t,
        Type::A
            | Type::AAAA
            | Type::NS
            | Type::CNAME
            | Type::PTR
            | Type::MX
            | Type::SOA
            | Type::TXT
            | Type::SRV
            | Type::TLSA
            | Type::OPT
    ) || names_arity(t).is_some()
}

fn take<'a>(msg: &'a [u8], pos: &mut usize, end: usize, n: usize) -> Result<&'a [u8], Error> {
    let stop = pos
        .checked_add(n)
        .filter(|&s| s <= end)
        .ok_or(Error::Truncated)?;
    let s = msg.get(*pos..stop).ok_or(Error::Truncated)?;
    *pos = stop;
    Ok(s)
}

pub(super) fn read_u16(msg: &[u8], pos: &mut usize, end: usize) -> Result<u16, Error> {
    let b = take(msg, pos, end, 2)?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

pub(super) fn read_u32(msg: &[u8], pos: &mut usize, end: usize) -> Result<u32, Error> {
    let b = take(msg, pos, end, 4)?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// The SRV (RFC 2782) or TLSA (RFC 6698 2.1) RDATA from `*pos` to `end`, as `rtype` says.
fn decode_mail(msg: &[u8], pos: &mut usize, end: usize, rtype: Type) -> Result<Rdata, Error> {
    let mismatch = Error::RdataLengthMismatch { rtype: rtype.0 };
    if rtype == Type::TLSA {
        let b = take(msg, pos, end, 3).map_err(|_| mismatch)?;
        let (usage, selector, matching) = (b[0], b[1], b[2]);
        let rest = end - *pos;
        return Ok(Rdata::Tlsa {
            usage,
            selector,
            matching,
            data: take(msg, pos, end, rest)?.to_vec(),
        });
    }
    let mut v = [0u16; 3];
    for slot in &mut v {
        *slot = read_u16(msg, pos, end).map_err(|_| mismatch.clone())?;
    }
    let (target, next) = Name::decode(msg, *pos, end)?;
    *pos = next;
    Ok(Rdata::Srv {
        priority: v[0],
        weight: v[1],
        port: v[2],
        target,
    })
}

/// How the RDATA window `msg[start..start + len]` of a record of the given type is read.
pub(super) type RdataDecoder = fn(&[u8], usize, usize, Type) -> Result<Rdata, Error>;

impl Rdata {
    /// The record type this RDATA belongs to.
    #[must_use]
    pub fn rtype(&self) -> Type {
        match self {
            Self::A(_) => Type::A,
            Self::Aaaa(_) => Type::AAAA,
            Self::Ns(_) => Type::NS,
            Self::Cname(_) => Type::CNAME,
            Self::Ptr(_) => Type::PTR,
            Self::Mx { .. } => Type::MX,
            Self::Soa(_) => Type::SOA,
            Self::Txt(_) => Type::TXT,
            Self::Srv { .. } => Type::SRV,
            Self::Tlsa { .. } => Type::TLSA,
            Self::Opt(_) => Type::OPT,
            Self::Names { rtype, .. } | Self::Unknown { rtype, .. } => *rtype,
        }
    }

    /// Decode the RDATA window `msg[start..start + len]` of a record of type `rtype`. Names inside may point
    /// anywhere earlier in `msg`.
    pub(super) fn decode(msg: &[u8], start: usize, len: usize, rtype: Type) -> Result<Self, Error> {
        let end = start
            .checked_add(len)
            .filter(|&e| e <= msg.len())
            .ok_or(Error::RdataLengthOverrun)?;
        let mismatch = Error::RdataLengthMismatch { rtype: rtype.0 };
        let mut pos = start;
        let name = |pos: &mut usize| -> Result<Name, Error> {
            let (n, next) = Name::decode(msg, *pos, end)?;
            *pos = next;
            Ok(n)
        };
        let rd = match rtype {
            Type::A => {
                let b = take(msg, &mut pos, end, 4).map_err(|_| mismatch.clone())?;
                Self::A(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
            }
            Type::AAAA => {
                let b = take(msg, &mut pos, end, 16).map_err(|_| mismatch.clone())?;
                let mut o = [0u8; 16];
                o.copy_from_slice(b);
                Self::Aaaa(Ipv6Addr::from(o))
            }
            Type::NS => Self::Ns(name(&mut pos)?),
            Type::CNAME => Self::Cname(name(&mut pos)?),
            Type::PTR => Self::Ptr(name(&mut pos)?),
            Type::MX => {
                let preference = read_u16(msg, &mut pos, end).map_err(|_| mismatch.clone())?;
                Self::Mx {
                    preference,
                    exchange: name(&mut pos)?,
                }
            }
            Type::SOA => {
                let mname = name(&mut pos)?;
                let rname = name(&mut pos)?;
                let mut v = [0u32; 5];
                for slot in &mut v {
                    *slot = read_u32(msg, &mut pos, end).map_err(|_| mismatch.clone())?;
                }
                Self::Soa(Soa {
                    mname,
                    rname,
                    serial: v[0],
                    refresh: v[1],
                    retry: v[2],
                    expire: v[3],
                    minimum: v[4],
                })
            }
            Type::TXT => {
                let mut strings = Vec::new();
                while pos < end {
                    let l = usize::from(*msg.get(pos).ok_or(Error::Truncated)?);
                    pos += 1;
                    let s = take(msg, &mut pos, end, l).map_err(|_| mismatch.clone())?;
                    strings.push(s.to_vec());
                }
                if strings.is_empty() {
                    return Err(Error::EmptyTxt);
                }
                Self::Txt(strings)
            }
            Type::SRV | Type::TLSA => decode_mail(msg, &mut pos, end, rtype)?,
            Type::OPT => {
                let mut options = Vec::new();
                while pos < end {
                    let code = read_u16(msg, &mut pos, end).map_err(|_| Error::OptionOverrun)?;
                    let l = usize::from(
                        read_u16(msg, &mut pos, end).map_err(|_| Error::OptionOverrun)?,
                    );
                    let data = take(msg, &mut pos, end, l).map_err(|_| Error::OptionOverrun)?;
                    options.push(EdnsOption {
                        code: OptionCode(code),
                        data: data.to_vec(),
                    });
                }
                Self::Opt(options)
            }
            t if names_arity(t).is_some() => {
                let n = names_arity(t).unwrap_or(0);
                let mut names = Vec::with_capacity(n);
                for _ in 0..n {
                    names.push(name(&mut pos)?);
                }
                Self::Names { rtype: t, names }
            }
            _ => {
                let data = match expand(msg, start, end, rtype)? {
                    Some(data) => data,
                    None => msg.get(start..end).ok_or(Error::Truncated)?.to_vec(),
                };
                pos = end;
                Self::Unknown { rtype, data }
            }
        };
        if pos != end {
            return Err(mismatch);
        }
        Ok(rd)
    }

    /// Append the RDATA octets. Embedded names are compressed only for the types RFC 1035 defines and only when
    /// `comp` is given (RFC 3597 4).
    pub(super) fn write(
        &self,
        out: &mut Vec<u8>,
        mut comp: Option<&mut Compressor>,
    ) -> Result<(), Error> {
        match self {
            Self::A(a) => out.extend_from_slice(&a.octets()),
            Self::Aaaa(a) => out.extend_from_slice(&a.octets()),
            Self::Ns(n) | Self::Cname(n) | Self::Ptr(n) => n.write(out, comp),
            Self::Mx {
                preference,
                exchange,
            } => {
                out.extend_from_slice(&preference.to_be_bytes());
                exchange.write(out, comp);
            }
            Self::Soa(s) => {
                s.mname.write(out, comp.as_deref_mut());
                s.rname.write(out, comp);
                for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            Self::Txt(strings) => {
                if strings.is_empty() {
                    return Err(Error::EmptyTxt);
                }
                for s in strings {
                    out.push(u8::try_from(s.len()).map_err(|_| Error::CharStringTooLong)?);
                    out.extend_from_slice(s);
                }
            }
            Self::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                for v in [priority, weight, port] {
                    out.extend_from_slice(&v.to_be_bytes());
                }
                target.write(out, None);
            }
            Self::Tlsa {
                usage,
                selector,
                matching,
                data,
            } => {
                out.extend_from_slice(&[*usage, *selector, *matching]);
                out.extend_from_slice(data);
            }
            Self::Names { rtype, names } => {
                if names_arity(*rtype) != Some(names.len()) {
                    return Err(Error::RdataLengthMismatch { rtype: rtype.0 });
                }
                for n in names {
                    n.write(out, comp.as_deref_mut());
                }
            }
            Self::Opt(options) => {
                for o in options {
                    let l = u16::try_from(o.data.len()).map_err(|_| Error::RdataTooLong)?;
                    out.extend_from_slice(&o.code.0.to_be_bytes());
                    out.extend_from_slice(&l.to_be_bytes());
                    out.extend_from_slice(&o.data);
                }
            }
            Self::Unknown { rtype, data } => {
                check_opaque(*rtype, data)?;
                out.extend_from_slice(data);
            }
        }
        Ok(())
    }
}

/// A resource record (RFC 1035 4.1.3). The type is carried by the RDATA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Owner name.
    pub name: Name,
    /// CLASS. For an OPT record this is the requestor's UDP payload size; see [`Edns`].
    pub class: Class,
    /// TTL as on the wire. For an OPT record this is the extended RCODE, version and flags; see [`Edns`].
    pub ttl: Ttl,
    /// The typed RDATA.
    pub rdata: Rdata,
}

impl Record {
    /// The record type.
    #[must_use]
    pub fn rtype(&self) -> Type {
        self.rdata.rtype()
    }

    /// Decode at `*pos`, advancing it past the record.
    pub(super) fn decode(
        msg: &[u8],
        pos: &mut usize,
        decode_rdata: RdataDecoder,
    ) -> Result<Self, Error> {
        let (name, mut p) = Name::decode(msg, *pos, msg.len())?;
        let end = msg.len();
        let rtype = Type(read_u16(msg, &mut p, end)?);
        let class = Class(read_u16(msg, &mut p, end)?);
        let ttl = Ttl::from_wire(read_u32(msg, &mut p, end)?);
        let rdlen = usize::from(read_u16(msg, &mut p, end)?);
        if p + rdlen > end {
            return Err(Error::RdataLengthOverrun);
        }
        let rdata = decode_rdata(msg, p, rdlen, rtype)?;
        *pos = p + rdlen;
        Ok(Self {
            name,
            class,
            ttl,
            rdata,
        })
    }

    /// Append the record, compressing when `comp` is given.
    pub(super) fn write(
        &self,
        out: &mut Vec<u8>,
        mut comp: Option<&mut Compressor>,
    ) -> Result<(), Error> {
        self.name.write(out, comp.as_deref_mut());
        out.extend_from_slice(&self.rtype().0.to_be_bytes());
        out.extend_from_slice(&self.class.0.to_be_bytes());
        out.extend_from_slice(&self.ttl.get().to_be_bytes());
        let len_at = out.len();
        out.extend_from_slice(&[0, 0]);
        self.rdata.write(out, comp)?;
        let rdlen = u16::try_from(out.len() - len_at - 2).map_err(|_| Error::RdataTooLong)?;
        if let Some(slot) = out.get_mut(len_at..len_at + 2) {
            slot.copy_from_slice(&rdlen.to_be_bytes());
        }
        Ok(())
    }
}

/// The OPT pseudo-record viewed as EDNS(0) fields (RFC 6891 6.1.2, 6.1.3, 6.1.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edns {
    /// The sender's UDP payload size (OPT CLASS).
    pub udp_payload: u16,
    /// The upper eight bits of the extended RCODE.
    pub extended_rcode: u8,
    /// VERSION.
    pub version: u8,
    /// The 16 flag bits, DO included, kept raw.
    pub flags: u16,
    /// The options, in wire order.
    pub options: Vec<EdnsOption>,
}

impl Edns {
    /// The DO flag (the top bit of the flags field).
    #[must_use]
    pub const fn dnssec_ok(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// Build the OPT record (owner root).
    #[must_use]
    pub fn to_record(&self) -> Record {
        let ttl = (u32::from(self.extended_rcode) << 24)
            | (u32::from(self.version) << 16)
            | u32::from(self.flags);
        Record {
            name: Name::root(),
            class: Class(self.udp_payload),
            ttl: Ttl::from_wire(ttl),
            rdata: Rdata::Opt(self.options.clone()),
        }
    }

    /// View `rec` as EDNS. `Ok(None)` when it is not an OPT record.
    ///
    /// # Errors
    /// [`Error::OptOwnerNotRoot`] when an OPT record has an owner other than the root.
    pub fn from_record(rec: &Record) -> Result<Option<Self>, Error> {
        let Rdata::Opt(options) = &rec.rdata else {
            return Ok(None);
        };
        if !rec.name.is_root() {
            return Err(Error::OptOwnerNotRoot);
        }
        let t = rec.ttl.get();
        Ok(Some(Self {
            udp_payload: rec.class.0,
            extended_rcode: u8::try_from(t >> 24).unwrap_or(0),
            version: u8::try_from((t >> 16) & 0xff).unwrap_or(0),
            flags: u16::try_from(t & 0xffff).unwrap_or(0),
            options: options.clone(),
        }))
    }
}
