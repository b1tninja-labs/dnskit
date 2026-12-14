use core::fmt;

/// Everything the wire codec can refuse, as data. Each hostile-input case has its own variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Fewer than 12 octets. `id` is the message ID when at least two octets exist (RFC 1035 4.1.1).
    ShortHeader {
        /// The ID, recoverable when two octets are present.
        id: Option<u16>,
    },
    /// A field ran past the end of the message (or of its RDATA window).
    Truncated,
    /// A label octet with top bits `01`: the deprecated extended label type (RFC 6891 5).
    ExtendedLabelType,
    /// A label octet with top bits `10`: reserved (RFC 1035 4.1.4).
    ReservedLabelType,
    /// A label longer than 63 octets (encode side).
    LabelTooLong,
    /// A zero-length label inside a name (encode side).
    EmptyLabel,
    /// A name whose expanded wire form exceeds 255 octets.
    NameTooLong,
    /// A compression pointer to its own position.
    PointerSelf,
    /// A compression pointer to a later offset (this also catches two-name cycles).
    PointerForward,
    /// A compression pointer into the 12-octet header.
    PointerIntoHeader,
    /// A compression pointer at or past the end of the message.
    PointerOutOfBounds,
    /// Following pointers read back across an earlier pointer: a loop.
    PointerLoop,
    /// More pointer hops than the hard cap.
    TooManyPointers,
    /// Header counts that cannot fit in the remaining octets (5 per question, 11 per record).
    CountsExceedMessage,
    /// RDLENGTH runs past the end of the message.
    RdataLengthOverrun,
    /// RDATA of a known type with the wrong length, or with trailing bytes.
    RdataLengthMismatch {
        /// The record type.
        rtype: u16,
    },
    /// A TXT record with no character-strings.
    EmptyTxt,
    /// A character-string over 255 octets (encode side).
    CharStringTooLong,
    /// RDATA over 65535 octets: on encode, or on decode once the names in it are written out in full.
    RdataTooLong,
    /// An OPT record whose owner is not the root name.
    OptOwnerNotRoot,
    /// More than one OPT record in a message.
    MultipleOpt,
    /// An EDNS option whose length runs past RDLENGTH.
    OptionOverrun,
    /// A TTL outside 0..=2147483647 given to the checked constructor.
    TtlOutOfRange(u32),
    /// Bytes remain after the declared records.
    TrailingData,
    /// The output size cap cannot hold even the header and questions.
    CapTooSmall,
    /// More records or questions in a section than a 16-bit count can hold (encode side).
    TooManyRecords,
}

impl fmt::Display for Error {
    /// A readable sentence, then the variant in brackets so a log line can still be matched against the code.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.describe(f)?;
        write!(f, " [{self:?}]")
    }
}

impl Error {
    fn describe(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShortHeader { id: Some(id) } => {
                write!(f, "message shorter than the 12-octet header (id {id})")
            }
            Self::ShortHeader { id: None } => {
                f.write_str("message shorter than the 12-octet header")
            }
            Self::Truncated => {
                f.write_str("field runs past the end of the message or RDATA window")
            }
            Self::ExtendedLabelType => f.write_str("deprecated extended label type (01)"),
            Self::ReservedLabelType => f.write_str("reserved label type (10)"),
            Self::LabelTooLong => f.write_str("label longer than 63 octets"),
            Self::EmptyLabel => f.write_str("zero-length label inside a name"),
            Self::NameTooLong => f.write_str("name longer than 255 octets in wire form"),
            Self::PointerSelf => f.write_str("compression pointer to its own position"),
            Self::PointerForward => f.write_str("compression pointer to a later offset"),
            Self::PointerIntoHeader => f.write_str("compression pointer into the header"),
            Self::PointerOutOfBounds => {
                f.write_str("compression pointer at or past the end of the message")
            }
            Self::PointerLoop => f.write_str("compression pointers form a loop"),
            Self::TooManyPointers => f.write_str("too many compression pointer hops"),
            Self::CountsExceedMessage => {
                f.write_str("header counts cannot fit in the remaining octets")
            }
            Self::RdataLengthOverrun => f.write_str("RDLENGTH runs past the end of the message"),
            Self::RdataLengthMismatch { rtype } => {
                write!(f, "RDATA of type {rtype} has the wrong length or shape")
            }
            Self::EmptyTxt => f.write_str("TXT record with no character-strings"),
            Self::CharStringTooLong => f.write_str("character-string longer than 255 octets"),
            Self::RdataTooLong => f.write_str("RDATA longer than 65535 octets"),
            Self::OptOwnerNotRoot => f.write_str("OPT record whose owner is not the root name"),
            Self::MultipleOpt => f.write_str("more than one OPT record"),
            Self::OptionOverrun => f.write_str("EDNS option length runs past RDLENGTH"),
            Self::TtlOutOfRange(ttl) => write!(f, "TTL {ttl} is outside 0..=2147483647"),
            Self::TrailingData => f.write_str("bytes remain after the declared records"),
            Self::CapTooSmall => f.write_str("size cap cannot hold the header and questions"),
            Self::TooManyRecords => {
                f.write_str("more than 65535 records or questions in a section")
            }
        }
    }
}

impl std::error::Error for Error {}
