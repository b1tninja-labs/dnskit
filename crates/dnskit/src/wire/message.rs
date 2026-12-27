use super::name::Compressor;
use super::rdata::{RdataDecoder, read_u16};
use super::{Class, Counts, Edns, Error, HEADER_LEN, Header, Name, Rcode, Rdata, Record, Type};

/// Smallest possible question: a root name (1), QTYPE (2), QCLASS (2).
const MIN_QUESTION: usize = 5;
/// Smallest possible record: a root name (1), TYPE, CLASS, TTL (8) and RDLENGTH (2).
const MIN_RECORD: usize = 11;

/// A question (RFC 1035 4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// QNAME, original case kept.
    pub name: Name,
    /// QTYPE.
    pub qtype: Type,
    /// QCLASS.
    pub qclass: Class,
}

/// A whole DNS message. Section counts are derived from the vectors on encode.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// The header flags and codes (the RCODE here is the low four bits).
    pub header: Header,
    /// Questions, as many as the message carried.
    pub questions: Vec<Question>,
    /// Answer section.
    pub answers: Vec<Record>,
    /// Authority section.
    pub authority: Vec<Record>,
    /// Additional section.
    pub additional: Vec<Record>,
}

/// Options for [`Message::encode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeOptions {
    /// Compress names (RFC 1035 4.1.4). Embedded names are compressed only for the RFC 1035 types.
    pub compress: bool,
    /// Largest message in octets; records that do not fit are left out at a record boundary.
    pub max_size: Option<usize>,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            compress: true,
            max_size: None,
        }
    }
}

/// The result of an encode: the bytes and how much of the message fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    /// The message octets. TC is not set; deciding that is the caller's job.
    pub bytes: Vec<u8>,
    /// Questions written (always all of them when encoding succeeds).
    pub questions: usize,
    /// Answer records written.
    pub answers: usize,
    /// Authority records written.
    pub authority: usize,
    /// Additional records written.
    pub additional: usize,
    /// False when the size cap cut the message: the first record that did not fit and everything after it (in section
    /// order) were left out.
    pub complete: bool,
}

impl Message {
    /// Decode a whole message.
    ///
    /// Header counts are checked against the octets that remain (5 per question, 11 per record) before anything is
    /// allocated, and bytes after the declared records are an error.
    ///
    /// # Errors
    /// Any [`Error`] describing the first problem found.
    pub fn decode(buf: &[u8]) -> Result<Self, Error> {
        Self::decode_with(buf, Rdata::decode)
    }

    /// [`Message::decode`] with the reading of each record's RDATA chosen by the caller.
    pub(super) fn decode_with(buf: &[u8], rdata: RdataDecoder) -> Result<Self, Error> {
        let (header, counts) = Header::decode(buf)?;
        let remaining = buf.len().saturating_sub(HEADER_LEN);
        let (qd, an, ns, ar) = (
            usize::from(counts.qd),
            usize::from(counts.an),
            usize::from(counts.ns),
            usize::from(counts.ar),
        );
        let need = qd * MIN_QUESTION + (an + ns + ar) * MIN_RECORD;
        if need > remaining {
            return Err(Error::CountsExceedMessage);
        }
        let mut pos = HEADER_LEN;
        let mut questions = Vec::with_capacity(qd);
        for _ in 0..qd {
            let (name, mut p) = Name::decode(buf, pos, buf.len())?;
            let qtype = Type(read_u16(buf, &mut p, buf.len())?);
            let qclass = Class(read_u16(buf, &mut p, buf.len())?);
            pos = p;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let mut section = |n: usize| -> Result<Vec<Record>, Error> {
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                v.push(Record::decode(buf, &mut pos, rdata)?);
            }
            Ok(v)
        };
        let answers = section(an)?;
        let authority = section(ns)?;
        let additional = section(ar)?;
        if pos != buf.len() {
            return Err(Error::TrailingData);
        }
        Ok(Self {
            header,
            questions,
            answers,
            authority,
            additional,
        })
    }

    /// The OPT record as EDNS fields, searched in the additional section wherever it sits.
    ///
    /// # Errors
    /// [`Error::MultipleOpt`] for more than one OPT, [`Error::OptOwnerNotRoot`] for a non-root owner.
    pub fn edns(&self) -> Result<Option<Edns>, Error> {
        let mut found = None;
        for rec in &self.additional {
            if let Some(e) = Edns::from_record(rec)? {
                if found.is_some() {
                    return Err(Error::MultipleOpt);
                }
                found = Some(e);
            }
        }
        Ok(found)
    }

    /// The full response code: the header's four bits plus the OPT's upper eight when an OPT is present and valid.
    #[must_use]
    pub fn rcode(&self) -> Rcode {
        let upper = match self.edns() {
            Ok(Some(e)) => u16::from(e.extended_rcode),
            _ => 0,
        };
        Rcode((upper << 4) | (self.header.rcode.0 & 0x0f))
    }

    /// Encode to wire form.
    ///
    /// # Errors
    /// [`Error::CapTooSmall`] when the header and questions alone exceed `max_size`; [`Error::TooManyRecords`] for a
    /// section over 65535; and value errors from RDATA such as [`Error::CharStringTooLong`].
    ///
    /// Encoding refuses values that [`Message::decode`] would reject: an empty [`Rdata::Txt`](super::Rdata::Txt)
    /// ([`Error::EmptyTxt`]), a [`Rdata::Names`](super::Rdata::Names) with the wrong number of names for its type, and
    /// a [`Rdata::Unknown`](super::Rdata::Unknown) whose type the codec structures but whose octets do not decode as
    /// that type ([`Error::RdataLengthMismatch`] and the other RDATA errors).
    pub fn encode(&self, opts: &EncodeOptions) -> Result<Encoded, Error> {
        let cap = opts.max_size.unwrap_or(usize::MAX);
        let count = |n: usize| u16::try_from(n).map_err(|_| Error::TooManyRecords);
        count(self.questions.len())?;
        count(self.answers.len())?;
        count(self.authority.len())?;
        count(self.additional.len())?;
        let mut out = vec![0u8; HEADER_LEN];
        let mut comp = Compressor::default();
        for q in &self.questions {
            q.name.write(&mut out, opts.compress.then_some(&mut comp));
            out.extend_from_slice(&q.qtype.0.to_be_bytes());
            out.extend_from_slice(&q.qclass.0.to_be_bytes());
        }
        if out.len() > cap {
            return Err(Error::CapTooSmall);
        }
        let mut written = [0usize; 3];
        let mut complete = true;
        'sections: for (i, section) in [&self.answers, &self.authority, &self.additional]
            .into_iter()
            .enumerate()
        {
            for rec in section {
                let start = out.len();
                rec.write(&mut out, opts.compress.then_some(&mut comp))?;
                if out.len() > cap {
                    out.truncate(start);
                    complete = false;
                    break 'sections;
                }
                written[i] += 1;
            }
        }
        let counts = Counts {
            qd: count(self.questions.len())?,
            an: count(written[0])?,
            ns: count(written[1])?,
            ar: count(written[2])?,
        };
        if let Some(h) = out.get_mut(..HEADER_LEN) {
            h.copy_from_slice(&self.header.encode(counts));
        }
        Ok(Encoded {
            bytes: out,
            questions: self.questions.len(),
            answers: written[0],
            authority: written[1],
            additional: written[2],
            complete,
        })
    }
}

/// The single question of a message that may not decode, if QDCOUNT is 1 and the question itself parses. The
/// result is a fresh value, not a slice of the input.
pub(crate) fn peek_question(buf: &[u8]) -> Option<Question> {
    let mut qdcount_at = 4;
    if read_u16(buf, &mut qdcount_at, buf.len()).ok()? != 1 {
        return None;
    }
    let (name, mut p) = Name::decode(buf, HEADER_LEN, buf.len()).ok()?;
    let qtype = Type(read_u16(buf, &mut p, buf.len()).ok()?);
    let qclass = Class(read_u16(buf, &mut p, buf.len()).ok()?);
    Some(Question {
        name,
        qtype,
        qclass,
    })
}
