//! TCP length-prefix framing for DNS messages (RFC 1035 4.2.2, RFC 7766 8).
//!
//! Over a byte stream every DNS message is preceded by a two-octet, big-endian length that does not count
//! itself. [`frame`] writes the prefix and the message as one contiguous buffer, so a caller can issue a
//! single write (RFC 7766 8). [`Reassembler`] reads the other direction: it is fed the stream in arbitrary
//! pieces and yields whole messages one at a time.
//!
//! This module is sans-I/O and has no clock. [`Reassembler`] reports how many octets it holds and what it
//! still needs as data, so a caller can reset an idle timer only when a *whole* message arrives, as RFC 7766
//! 6.2.3 recommends, and not on every segment.
//!
//! Hostile-input stance: a length of zero, a length under the 12-octet header, or a length above the
//! configured maximum is an error reported *before* any octet of the body is buffered. The reassembler never
//! holds more than one partial message, so its memory is bounded by the maximum, whatever the peer sends.
//! After an error the stream cannot be resynchronised; the reassembler keeps returning that error and the
//! caller is expected to close the connection.

use core::fmt;

/// The size of a DNS header in octets; no valid message is shorter (RFC 1035 4.1.1). One definition, in
/// [`crate::wire`], re-exported here.
pub use crate::wire::HEADER_LEN;

/// The largest message a two-octet length can describe.
pub const MAX_MESSAGE_LEN: usize = 65_535;

/// A framing error. Every variant names the offending length so the caller can log it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// The length prefix, or the message to be framed, was zero octets long.
    ZeroLength,
    /// The message is shorter than the 12-octet DNS header.
    TooShort {
        /// The length found.
        len: usize,
    },
    /// The message is longer than the allowed maximum.
    TooLong {
        /// The length found.
        len: usize,
        /// The maximum in force.
        max: usize,
    },
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroLength => write!(f, "DNS stream message length is zero"),
            Self::TooShort { len } => write!(
                f,
                "DNS stream message length {len} is under the {HEADER_LEN}-octet header"
            ),
            Self::TooLong { len, max } => {
                write!(
                    f,
                    "DNS stream message length {len} exceeds the maximum {max}"
                )
            }
        }
    }
}

impl core::error::Error for StreamError {}

/// Checks a message length against the header minimum and `max`.
const fn check_len(len: usize, max: usize) -> Result<(), StreamError> {
    if len == 0 {
        Err(StreamError::ZeroLength)
    } else if len < HEADER_LEN {
        Err(StreamError::TooShort { len })
    } else if len > max {
        Err(StreamError::TooLong { len, max })
    } else {
        Ok(())
    }
}

/// Clamps a configured maximum into the range a two-octet length can carry and a header requires.
const fn clamp_max(max: usize) -> usize {
    if max < HEADER_LEN {
        HEADER_LEN
    } else if max > MAX_MESSAGE_LEN {
        MAX_MESSAGE_LEN
    } else {
        max
    }
}

/// Writes `message` preceded by its two-octet big-endian length, as one contiguous buffer.
///
/// The limit is the 65535 octets a two-octet length can describe; see [`frame_with_max`] for a lower one.
///
/// # Errors
///
/// [`StreamError::ZeroLength`], [`StreamError::TooShort`] or [`StreamError::TooLong`].
pub fn frame(message: &[u8]) -> Result<Vec<u8>, StreamError> {
    frame_with_max(message, MAX_MESSAGE_LEN)
}

/// Like [`frame`] with a configured maximum message length.
///
/// `max` is not validated: it is silently clamped into 12..=65535, the same as [`Reassembler::new`]. A `max` below 12
/// therefore behaves as 12 (a 12-octet message is accepted) and one above 65535 behaves as 65535 (the two-octet
/// length cannot say more). Callers that need a stricter bound must check it themselves.
///
/// The check happens before the output buffer is allocated.
///
/// # Errors
///
/// [`StreamError::ZeroLength`], [`StreamError::TooShort`] or [`StreamError::TooLong`].
pub fn frame_with_max(message: &[u8], max: usize) -> Result<Vec<u8>, StreamError> {
    let max = clamp_max(max);
    let len = message.len();
    check_len(len, max)?;
    // `check_len` bounded `len` by `max <= 65535`, so the conversion cannot fail; map it to an error
    // rather than assume.
    let prefix = u16::try_from(len)
        .map_err(|_| StreamError::TooLong {
            len,
            max: MAX_MESSAGE_LEN,
        })?
        .to_be_bytes();
    let mut out = Vec::with_capacity(len.saturating_add(2));
    out.extend_from_slice(&prefix);
    out.extend_from_slice(message);
    Ok(out)
}

/// An incremental reader of length-prefixed DNS messages.
///
/// Feed it with [`Reassembler::next_message`] until it returns `Ok(None)`, then wait for more bytes.
#[derive(Debug, Clone)]
pub struct Reassembler {
    max: usize,
    /// The first octet of a length prefix whose second octet has not arrived.
    prefix_high: Option<u8>,
    /// The length of the message being collected, once the prefix is complete.
    want: Option<usize>,
    body: Vec<u8>,
    failed: Option<StreamError>,
    completed: u64,
}

impl Reassembler {
    /// A reassembler that refuses messages longer than `max_message` octets.
    ///
    /// `max_message` is clamped to 12..=65535: below 12 nothing valid fits, above 65535 a two-octet length
    /// cannot say it.
    #[must_use]
    pub const fn new(max_message: usize) -> Self {
        Self {
            max: clamp_max(max_message),
            prefix_high: None,
            want: None,
            body: Vec::new(),
            failed: None,
            completed: 0,
        }
    }

    /// The maximum message length in force.
    #[must_use]
    pub const fn max_message(&self) -> usize {
        self.max
    }

    /// Consumes octets from the front of `input` and returns the next whole message, if one completes.
    ///
    /// `input` is advanced past exactly the octets used. After `Ok(Some(_))` call again with the same
    /// `input` until it returns `Ok(None)`, which means `input` is exhausted and more bytes are needed.
    /// A partial message is never an error.
    ///
    /// # Errors
    ///
    /// A bad length prefix, reported before the body is buffered. The error is sticky: the framing is
    /// lost, so every later call returns it again and the connection should be closed.
    pub fn next_message(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>, StreamError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        while self.want.is_none() {
            let Some((&octet, rest)) = input.split_first() else {
                return Ok(None);
            };
            *input = rest;
            match self.prefix_high.take() {
                None => self.prefix_high = Some(octet),
                Some(high) => {
                    let len = usize::from(u16::from_be_bytes([high, octet]));
                    if let Err(err) = check_len(len, self.max) {
                        self.failed = Some(err);
                        return Err(err);
                    }
                    self.want = Some(len);
                }
            }
        }
        let Some(want) = self.want else {
            return Ok(None);
        };
        let missing = want.saturating_sub(self.body.len());
        let take = missing.min(input.len());
        let Some((head, rest)) = input.split_at_checked(take) else {
            return Ok(None);
        };
        *input = rest;
        self.body.extend_from_slice(head);
        if self.body.len() >= want {
            self.want = None;
            self.completed = self.completed.saturating_add(1);
            return Ok(Some(core::mem::take(&mut self.body)));
        }
        Ok(None)
    }

    /// Octets held for an unfinished message, prefix included. Never more than `max_message() + 2`.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        let prefix = if self.want.is_some() {
            2
        } else {
            usize::from(self.prefix_high.is_some())
        };
        self.body.len().saturating_add(prefix)
    }

    /// True when nothing of an unfinished message is held, i.e. the stream sits on a message boundary.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.buffered_len() == 0
    }

    /// The fewest further octets that can complete the message in progress.
    ///
    /// On a boundary this is 14: the two prefix octets plus the smallest legal message, 12. With half a
    /// prefix read it is 13. Once the length is known it is exactly what is missing.
    #[must_use]
    pub fn octets_needed(&self) -> usize {
        match (self.want, self.prefix_high) {
            (Some(want), _) => want.saturating_sub(self.body.len()),
            (None, Some(_)) => 1 + HEADER_LEN,
            (None, None) => 2 + HEADER_LEN,
        }
    }

    /// How many whole messages have been yielded. A caller's idle timer resets when this moves.
    #[must_use]
    pub const fn completed(&self) -> u64 {
        self.completed
    }

    /// The error that ended the stream, if any.
    #[must_use]
    pub const fn failure(&self) -> Option<StreamError> {
        self.failed
    }
}

impl Default for Reassembler {
    /// A reassembler with the largest maximum, 65535 octets.
    fn default() -> Self {
        Self::new(MAX_MESSAGE_LEN)
    }
}
