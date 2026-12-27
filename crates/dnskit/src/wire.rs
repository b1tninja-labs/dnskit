//! The DNS wire codec: header, names with compression, questions, resource records, RDATA, EDNS(0) and whole messages.
//!
//! Everything here is sans-I/O and total: decoding takes a byte slice and returns an [`Error`] or a value, and never
//! panics, whatever the bytes. Numeric constants come from RFC 1035, RFC 3596, RFC 6891 and the IANA DNS parameters
//! registry (`dns-parameters.xml`, registry updated 2026-12-07).

mod codes;
mod error;
mod header;
#[cfg(feature = "mdns")]
mod lenient;
mod message;
mod name;
mod rdata;

pub use codes::{Class, Opcode, OptionCode, Rcode, Type};
pub use error::Error;
pub use header::{Counts, HEADER_LEN, Header};
pub(crate) use message::peek_question;
pub use message::{EncodeOptions, Encoded, Message, Question};
pub use name::{MAX_LABEL_LEN, MAX_NAME_LEN, Name, PresentationError};
pub use rdata::{Edns, EdnsOption, Rdata, Record, Soa, Ttl};
pub(crate) use rdata::{check_opaque, is_structured, names_arity};
