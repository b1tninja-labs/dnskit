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
    /// RDATA over 65535 octets (encode side).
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}
