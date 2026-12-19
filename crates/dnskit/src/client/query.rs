use super::Error;
use crate::wire::{
    Class, Edns, EdnsOption, EncodeOptions, HEADER_LEN, Header, Message, Name, Opcode, OptionCode,
    Question, Rcode, Type,
};

/// The smallest EDNS UDP payload size a query may state (RFC 6891 6.2.5).
pub const MIN_EDNS_PAYLOAD: u16 = 512;

/// A standard query: OPCODE 0, one question, RD as asked, a caller-supplied ID, and optionally an OPT record with the
/// stated UDP payload size (RFC 1035 4.1.1, 4.1.2; RFC 6891 6.1). AD, CD and DO are clear unless asked for.
///
/// Nothing here validates DNSSEC. The AD bit of a response is only the answering server's claim: rely on it only when
/// that server is a trusted security-aware recursive resolver reached over a secure channel (RFC 4035 4.9.3).
///
/// The library draws no random numbers: the ID is an argument. Choosing it unpredictably is the caller's duty
/// (RFC 5452 9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // four independent header and EDNS flags
pub struct Query {
    id: u16,
    question: Question,
    rd: bool,
    edns_payload: Option<u16>,
    authentic_data: bool,
    checking_disabled: bool,
    dnssec_ok: bool,
    padding: Option<u16>,
}

impl Query {
    /// A query for `name` and `qtype` in class IN, with RD set and no EDNS.
    ///
    /// # Errors
    /// [`Error::InvalidQtype`] for OPT, TSIG and type 0, which cannot appear in a question.
    pub fn new(id: u16, name: Name, qtype: Type) -> Result<Self, Error> {
        if matches!(qtype, Type::OPT | Type::TSIG) || qtype.0 == 0 {
            return Err(Error::InvalidQtype(qtype));
        }
        Ok(Self {
            id,
            question: Question {
                name,
                qtype,
                qclass: Class::IN,
            },
            rd: true,
            edns_payload: None,
            authentic_data: false,
            checking_disabled: false,
            dnssec_ok: false,
            padding: None,
        })
    }

    /// Set or clear RD (recursion desired).
    #[must_use]
    pub fn recursion_desired(mut self, rd: bool) -> Self {
        self.rd = rd;
        self
    }

    /// Replace QCLASS (IN by default).
    #[must_use]
    pub fn class(mut self, qclass: Class) -> Self {
        self.question.qclass = qclass;
        self
    }

    /// Set or clear AD, which in a query says that the caller understands the AD bit of the reply and wants it
    /// (RFC 6840 5.7).
    #[must_use]
    pub fn authentic_data(mut self, ad: bool) -> Self {
        self.authentic_data = ad;
        self
    }

    /// Set or clear CD, which asks a validating resolver to return its data even when it fails DNSSEC validation, so
    /// that the caller can validate it itself (RFC 4035 3.2.2). RFC 6840 5.9 says a validating resolver should set CD
    /// on every upstream query, so a caller doing its own validation sets it on every query. CD needs no OPT record.
    #[must_use]
    pub fn checking_disabled(mut self, cd: bool) -> Self {
        self.checking_disabled = cd;
        self
    }

    /// Set or clear DO, which asks for DNSSEC records (RFC 3225 3). DO travels in the OPT record, so setting it adds
    /// one stating [`MIN_EDNS_PAYLOAD`] unless [`Query::edns`] states another size, before or after this call.
    /// Clearing it keeps the OPT.
    #[must_use]
    pub fn dnssec_ok(mut self, dnssec_ok: bool) -> Self {
        self.dnssec_ok = dnssec_ok;
        if dnssec_ok {
            self.edns_payload.get_or_insert(MIN_EDNS_PAYLOAD);
        }
        self
    }

    /// Pad the query with the EDNS(0) Padding option (RFC 7830) so that its length is a multiple of `block` octets,
    /// which hides how long the name is on an encrypted transport. RFC 8467 4.1 recommends 128 for queries. It does
    /// nothing for privacy over cleartext. Like [`Query::dnssec_ok`] it adds an OPT record if there is none; a `block`
    /// of 0 pads nothing.
    #[must_use]
    pub fn padding(mut self, block: u16) -> Self {
        self.padding = (block > 0).then_some(block);
        if self.padding.is_some() {
            self.edns_payload.get_or_insert(MIN_EDNS_PAYLOAD);
        }
        self
    }

    /// Add an OPT record stating `payload` as the largest UDP message the caller will accept.
    ///
    /// # Errors
    /// [`Error::EdnsPayloadTooSmall`] under 512.
    pub fn edns(mut self, payload: u16) -> Result<Self, Error> {
        if payload < MIN_EDNS_PAYLOAD {
            return Err(Error::EdnsPayloadTooSmall(payload));
        }
        self.edns_payload = Some(payload);
        Ok(self)
    }

    /// The message ID.
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// The single question.
    #[must_use]
    pub const fn question(&self) -> &Question {
        &self.question
    }

    /// The stated EDNS payload size, if an OPT is sent.
    #[must_use]
    pub const fn edns_payload(&self) -> Option<u16> {
        self.edns_payload
    }

    /// The query as a [`Message`].
    #[must_use]
    pub fn to_message(&self) -> Message {
        let options = self.padding.map_or_else(Vec::new, |block| {
            // Header, question (name, type, class), OPT record without options, and the option's own header.
            let unpadded = HEADER_LEN + self.question.name.wire_len() + 4 + 11 + 4;
            let block = usize::from(block);
            vec![EdnsOption {
                code: OptionCode::PADDING,
                data: vec![0; (block - unpadded % block) % block],
            }]
        });
        let additional = self
            .edns_payload
            .map(|udp_payload| {
                Edns {
                    udp_payload,
                    extended_rcode: 0,
                    version: 0,
                    flags: if self.dnssec_ok { 0x8000 } else { 0 },
                    options,
                }
                .to_record()
            })
            .into_iter()
            .collect();
        Message {
            header: Header {
                id: self.id,
                qr: false,
                opcode: Opcode::QUERY,
                rd: self.rd,
                ad: self.authentic_data,
                cd: self.checking_disabled,
                rcode: Rcode::NOERROR,
                ..Header::default()
            },
            questions: vec![self.question.clone()],
            answers: Vec::new(),
            authority: Vec::new(),
            additional,
        }
    }

    /// The wire bytes of the query. A query has one name, so nothing is compressed.
    ///
    /// # Errors
    /// [`Error::Wire`] if the encoder refuses (not reachable for a [`Name`] that was built successfully).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let opts = EncodeOptions {
            compress: false,
            max_size: None,
        };
        Ok(self.to_message().encode(&opts)?.bytes)
    }
}
