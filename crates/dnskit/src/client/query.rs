use super::Error;
use crate::wire::{
    Class, Edns, EncodeOptions, Header, Message, Name, Opcode, Question, Rcode, Type,
};

/// The smallest EDNS UDP payload size a query may state (RFC 6891 6.2.5).
pub const MIN_EDNS_PAYLOAD: u16 = 512;

/// A standard query: OPCODE 0, one question, RD as asked, a caller-supplied ID, and optionally an OPT record with the
/// stated UDP payload size and DO clear (RFC 1035 4.1.1, 4.1.2; RFC 6891 6.1).
///
/// The library draws no random numbers: the ID is an argument. Choosing it unpredictably is the caller's duty
/// (RFC 5452 9.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    id: u16,
    question: Question,
    rd: bool,
    edns_payload: Option<u16>,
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

    /// Add an OPT record stating `payload` as the largest UDP message the caller will accept. DO stays clear.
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
        let additional = self
            .edns_payload
            .map(|udp_payload| {
                Edns {
                    udp_payload,
                    extended_rcode: 0,
                    version: 0,
                    flags: 0,
                    options: Vec::new(),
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
