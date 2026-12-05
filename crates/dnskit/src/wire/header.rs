use super::{Error, Opcode, Rcode};

/// Length of the fixed header in octets (RFC 1035 4.1.1).
pub const HEADER_LEN: usize = 12;

/// The flag and code fields of the 12-octet header (RFC 1035 4.1.1; RFC 6895 for the AD and CD bits).
///
/// Every bit is kept: `z` is the reserved bit after RA and is kept raw on decode.
#[allow(clippy::struct_excessive_bools)] // the header is a bit field: one bool per flag is the honest shape
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Message ID.
    pub id: u16,
    /// QR: true for a response.
    pub qr: bool,
    /// OPCODE (4 bits).
    pub opcode: Opcode,
    /// AA.
    pub aa: bool,
    /// TC.
    pub tc: bool,
    /// RD.
    pub rd: bool,
    /// RA.
    pub ra: bool,
    /// The reserved bit between RA and AD.
    pub z: bool,
    /// AD.
    pub ad: bool,
    /// CD.
    pub cd: bool,
    /// The low 4 bits of the RCODE. See [`Message::rcode`](super::Message::rcode) for the extended value.
    pub rcode: Rcode,
}

impl Default for Opcode {
    fn default() -> Self {
        Self::QUERY
    }
}

impl Default for Rcode {
    fn default() -> Self {
        Self::NOERROR
    }
}

/// The four section counts of the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    /// QDCOUNT.
    pub qd: u16,
    /// ANCOUNT.
    pub an: u16,
    /// NSCOUNT.
    pub ns: u16,
    /// ARCOUNT.
    pub ar: u16,
}

impl Header {
    /// The message ID, if at least two octets exist.
    #[must_use]
    pub fn peek_id(buf: &[u8]) -> Option<u16> {
        Some(u16::from_be_bytes([*buf.first()?, *buf.get(1)?]))
    }

    /// Decode the first 12 octets.
    ///
    /// # Errors
    /// [`Error::ShortHeader`] when fewer than 12 octets exist; it carries the ID if two exist.
    pub fn decode(buf: &[u8]) -> Result<(Self, Counts), Error> {
        let Some(h) = buf.get(..HEADER_LEN) else {
            return Err(Error::ShortHeader {
                id: Self::peek_id(buf),
            });
        };
        let (b2, b3) = (h[2], h[3]);
        let u = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
        let header = Self {
            id: u(0),
            qr: b2 & 0x80 != 0,
            opcode: Opcode((b2 >> 3) & 0x0f),
            aa: b2 & 0x04 != 0,
            tc: b2 & 0x02 != 0,
            rd: b2 & 0x01 != 0,
            ra: b3 & 0x80 != 0,
            z: b3 & 0x40 != 0,
            ad: b3 & 0x20 != 0,
            cd: b3 & 0x10 != 0,
            rcode: Rcode(u16::from(b3 & 0x0f)),
        };
        let counts = Counts {
            qd: u(4),
            an: u(6),
            ns: u(8),
            ar: u(10),
        };
        Ok((header, counts))
    }

    /// Encode to 12 octets with the given counts. Opcode and RCODE are masked to 4 bits.
    #[must_use]
    pub fn encode(&self, counts: Counts) -> [u8; HEADER_LEN] {
        let b2 = (u8::from(self.qr) << 7)
            | ((self.opcode.0 & 0x0f) << 3)
            | (u8::from(self.aa) << 2)
            | (u8::from(self.tc) << 1)
            | u8::from(self.rd);
        #[allow(clippy::cast_possible_truncation)]
        let b3 = (u8::from(self.ra) << 7)
            | (u8::from(self.z) << 6)
            | (u8::from(self.ad) << 5)
            | (u8::from(self.cd) << 4)
            | (self.rcode.0 & 0x0f) as u8;
        let mut out = [0u8; HEADER_LEN];
        out[0..2].copy_from_slice(&self.id.to_be_bytes());
        out[2] = b2;
        out[3] = b3;
        out[4..6].copy_from_slice(&counts.qd.to_be_bytes());
        out[6..8].copy_from_slice(&counts.an.to_be_bytes());
        out[8..10].copy_from_slice(&counts.ns.to_be_bytes());
        out[10..12].copy_from_slice(&counts.ar.to_be_bytes());
        out
    }
}
