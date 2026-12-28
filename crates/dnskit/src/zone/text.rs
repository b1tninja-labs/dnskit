//! A subset of the RFC 1035 master-file format as zone input (row `zone.text`, owner decision D13).
//!
//! The text is turned into a [`Zone`] through [`Zone::builder`], so every rule of the model (apex SOA, CNAME
//! exclusivity, TTL range, what a delegation may hold) is enforced by the same code as for the Rust API. This module
//! only reads syntax, and refuses everything outside the subset with a line number. Delegation is off unless
//! [`parse_with`] switches it on; DS has no text of its own here and is written `TYPE43 \# ...`.
//!
//! # The subset
//!
//! * A UTF-8 byte order mark at the very start of the text is skipped.
//! * Entries: blank lines and comments (`;`), `$ORIGIN`, `$TTL` and resource records. `$ORIGIN` is RFC 1035 5.1;
//!   `$TTL` is not in RFC 1035 and comes from RFC 2308 4.
//! * Owner: a name (relative, absolute, or `@` for the current origin), or blank (a record line that starts with a
//!   space or tab) for the previous owner (RFC 1035 5.1).
//! * Optional TTL (decimal seconds, 0 to 2147483647, no `1h` units) and class (`IN` only), in either order. Both default
//!   to the last stated value (RFC 1035 5.1) until a `$TTL` appears; from then on an omitted TTL is the `$TTL` value
//!   whatever the records between state (RFC 2308 4), and the class stays the last stated. A record with no TTL and
//!   none before it is an error.
//! * Names: labels separated by dots, `\DDD` (decimal octet) and `\X` escapes (RFC 1035 5.1). A name that ends in an
//!   unescaped dot is absolute.
//! * Parentheses group lines into one entry (RFC 1035 5.1), so a multi-line SOA is one record.
//! * RDATA for `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `PTR`, `MX`, `TXT`, `SRV` (RFC 2782) and `TLSA`. TXT strings are bare
//!   words or `"quoted"` strings with `\"`, `\\`, `\DDD` and `\X` escapes; a quoted string must close on its own line.
//!   TLSA is three decimal fields, then at least one octet of hex in any number of words, which may split an octet
//!   (RFC 6698 2.2). Only the generic form below can write a TLSA with none.
//! * The generic syntax of RFC 3597 5: a type written `TYPEnnn` and RDATA written `\# <length> <hex words>`. A type
//!   this parser has no text for becomes [`Rdata::Unknown`], carried bit-exact; a known type written that way
//!   (`TYPE1 \# 4 c0000201`) becomes its typed RDATA. `TYPE1` and `CLASS1` also stand for `A` and `IN`. Wire-format
//!   names inside generic RDATA must not be compressed.
//!
//! Refused with a typed [`TextErrorKind`]: `$INCLUDE`, `$GENERATE`, any other `$` directive, any other type or class,
//! TTL units, nested parentheses, a TTL over 2147483647, generic RDATA whose length field disagrees with its hex,
//! odd hex words, more than 65535 octets, and the types 0, 41 (OPT), 128 to 255 (query and meta types) and 65535.
//! The erratum 563 line in RFC 1035 5.1 ("of the root.") is
//! editorial and plays no part.
//!
//! # Limits
//!
//! The input is capped at [`MAX_INPUT_LEN`] octets, a physical line at [`MAX_LINE_LEN`], an entry at
//! [`MAX_ENTRY_LINES`] lines and [`MAX_ENTRY_TOKENS`] tokens, and the zone at [`MAX_RECORDS`] records. Nothing is
//! recursive and no input makes the parser panic.
//!
//! # Zone origin
//!
//! [`parse_with_origin`] takes the origin from the caller. [`parse`] takes it from the first `$ORIGIN`, which must
//! come before any record. A later `$ORIGIN` only changes how relative names are completed.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::ZoneBuilder;
use super::{Zone, ZoneError, refused_type};
use crate::wire::{Error as WireError, Name, Rdata, Soa, Ttl, Type};

/// The largest input accepted, in octets.
pub const MAX_INPUT_LEN: usize = 1 << 20;
/// The longest physical line accepted, in octets, line terminator excluded.
pub const MAX_LINE_LEN: usize = 4096;
/// The most physical lines one parenthesised entry may span.
pub const MAX_ENTRY_LINES: usize = 256;
/// The most tokens one entry may hold.
pub const MAX_ENTRY_TOKENS: usize = 512;
/// The most records one zone text may hold.
pub const MAX_RECORDS: usize = 65_536;

/// Why a name token is not a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameProblem {
    /// A `\` escape that is not `\X` or three digits at most 255.
    BadEscape,
    /// An empty label (`a..b`, a leading dot).
    EmptyLabel,
    /// A label over 63 octets.
    LabelTooLong,
    /// A name over 255 octets in wire form.
    NameTooLong,
    /// A quoted string where a name belongs.
    Quoted,
}

/// What is wrong with a master-file text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextErrorKind {
    /// The input is longer than [`MAX_INPUT_LEN`].
    InputTooLarge,
    /// A line is longer than [`MAX_LINE_LEN`].
    LineTooLong,
    /// A parenthesised entry spans more than [`MAX_ENTRY_LINES`] lines.
    EntryTooLong,
    /// An entry holds more than [`MAX_ENTRY_TOKENS`] tokens.
    TooManyTokens,
    /// More than [`MAX_RECORDS`] records.
    TooManyRecords,
    /// A control octet (other than tab) or DEL outside a comment.
    InvalidByte,
    /// A `"` with no closing `"` on its line.
    UnterminatedString,
    /// A `)` with no `(`.
    UnbalancedParen,
    /// A `(` inside parentheses.
    NestedParen,
    /// The text ends inside parentheses; the line is where they opened.
    UnterminatedParen,
    /// `$INCLUDE` or `$GENERATE`: known, and outside the subset.
    UnsupportedDirective(String),
    /// A `$` directive that is not known.
    UnknownDirective(String),
    /// A directive with no operand.
    MissingOperand,
    /// Tokens after the end of an entry.
    TrailingTokens,
    /// A name token that is not a name.
    BadName(NameProblem),
    /// A relative name, `@`, or any record, before an origin is known.
    NoOrigin,
    /// A record with a blank owner and no owner before it.
    NoPreviousOwner,
    /// A TTL field that is not a plain decimal number.
    BadTtl,
    /// A TTL above 2147483647 (RFC 2181 8).
    TtlOutOfRange,
    /// A record with no TTL, no `$TTL` and no earlier TTL.
    NoTtl,
    /// A class other than `IN`.
    UnsupportedClass(String),
    /// A type outside the subset.
    UnsupportedType(String),
    /// The record ends before its RDATA does; the field says which part is missing.
    MissingRdata(&'static str),
    /// A decimal field that is not a number in range.
    BadNumber(&'static str),
    /// An A or AAAA address that does not parse.
    BadAddress,
    /// A TXT character-string over 255 octets.
    TxtStringTooLong,
    /// A `\` escape in a TXT string that is not `\X` or three digits at most 255.
    BadEscape,
    /// A type the zone cannot hold: reserved (0 and 65535), OPT (41), or a query or meta type (128 to 255).
    RefusedType(u16),
    /// A generic `\#` word (RFC 3597 5) that is not an even number of hexadecimal digits.
    BadHex,
    /// A generic `\#` form whose length field is not the number of octets the hex words decode to.
    GenericLengthMismatch {
        /// The octets the length field announced.
        declared: usize,
        /// The octets the hex words hold.
        actual: usize,
    },
    /// Generic RDATA longer than 65535 octets.
    GenericTooLong,
    /// Generic RDATA of a known type that is not valid for that type.
    BadRdata(&'static str),
    /// The zone model refused the records. The line is that of the offending record, or 0 when the whole zone is at
    /// fault (no SOA, say).
    Zone(ZoneError),
}

/// A load failure with the line it was found on (1-based; 0 for a whole-zone finding).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextError {
    /// The line, counting from 1. For a parenthesised entry, the line it started on.
    pub line: usize,
    /// What is wrong.
    pub kind: TextErrorKind,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            f.write_str("zone: ")?;
        } else {
            write!(f, "line {}: ", self.line)?;
        }
        match &self.kind {
            TextErrorKind::Zone(e) => write!(f, "{e}"),
            // At line 0 these two are about the text as a whole.
            TextErrorKind::NoOrigin if self.line == 0 => f.write_str("there is no $ORIGIN line"),
            TextErrorKind::InputTooLarge => {
                write!(f, "the input is longer than {MAX_INPUT_LEN} octets")
            }
            kind => write!(f, "{kind:?}"),
        }
    }
}

impl std::error::Error for TextError {}

/// Load a zone from master-file text; the origin is the first `$ORIGIN`.
///
/// # Errors
/// A [`TextError`] for the first problem found.
pub fn parse(text: &[u8]) -> Result<Zone, TextError> {
    load(text, None, |builder| builder)
}

/// Load a zone from master-file text with a caller-supplied origin (RFC 1035 5.1: "an argument to the master file
/// loading routine"). `$ORIGIN` lines still change how relative names are completed.
///
/// # Errors
/// A [`TextError`] for the first problem found.
pub fn parse_with_origin(text: &[u8], origin: &Name) -> Result<Zone, TextError> {
    load(text, Some(origin.clone()), |builder| builder)
}

/// Load a zone from master-file text into a builder the caller has configured, which is how text gets what only
/// [`ZoneBuilder`] switches on: [`ZoneBuilder::enable_wildcards`], [`ZoneBuilder::enable_delegation`],
/// [`ZoneBuilder::allow_non_test_origin`]. `origin` is as for [`parse_with_origin`]; records `configure` adds are loaded
/// with the text's.
///
/// ```
/// use dnskit::zone::text::parse_with;
///
/// let text = b"$ORIGIN lab.test.\n@ 60 IN SOA ns admin 1 1 1 1 60\n*.hosts 60 IN A 192.0.2.1\n";
/// let zone = parse_with(text, None, |builder| builder.enable_wildcards())?;
/// assert!(zone.wildcards_enabled());
/// # Ok::<(), dnskit::zone::text::TextError>(())
/// ```
///
/// # Errors
/// A [`TextError`] for the first problem found; its line is 0 for a record `configure` added.
pub fn parse_with(
    text: &[u8],
    origin: Option<&Name>,
    configure: impl FnOnce(ZoneBuilder) -> ZoneBuilder,
) -> Result<Zone, TextError> {
    load(text, origin.cloned(), configure)
}

struct Token {
    raw: Vec<u8>,
    quoted: bool,
}

struct Entry {
    line: usize,
    lines: usize,
    blank_owner: bool,
    tokens: Vec<Token>,
}

#[derive(Default)]
struct Loader {
    zone_origin: Option<Name>,
    origin: Option<Name>,
    last_owner: Option<Name>,
    last_ttl: Option<u32>,
    /// Whether a `$TTL` has been seen: from then on `last_ttl` is the `$TTL` value and records do not change it
    /// (RFC 2308 4); before it, an omitted TTL is the last one stated (RFC 1035 5.1).
    dollar_ttl: bool,
    records: Vec<(Name, u32, Rdata)>,
    lines: Vec<usize>,
}

const fn is_control(b: u8) -> bool {
    (b < 0x20 && b != b'\t') || b == 0x7f
}

fn load(
    text: &[u8],
    origin: Option<Name>,
    configure: impl FnOnce(ZoneBuilder) -> ZoneBuilder,
) -> Result<Zone, TextError> {
    let err = |line, kind| TextError { line, kind };
    if text.len() > MAX_INPUT_LEN {
        return Err(err(0, TextErrorKind::InputTooLarge));
    }
    let mut loader = Loader {
        zone_origin: origin.clone(),
        origin,
        ..Loader::default()
    };
    let mut entry: Option<Entry> = None;
    let mut depth = 0usize;
    let mut line_no = 0usize;
    // An editor may write a byte order mark first; it is not part of the first line.
    let text = text.strip_prefix(b"\xef\xbb\xbf").unwrap_or(text);
    for raw_line in text.split(|&b| b == b'\n') {
        line_no += 1;
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.len() > MAX_LINE_LEN {
            return Err(err(line_no, TextErrorKind::LineTooLong));
        }
        if let Some(e) = entry.as_mut() {
            e.lines += 1;
            if e.lines > MAX_ENTRY_LINES {
                return Err(err(e.line, TextErrorKind::EntryTooLong));
            }
        }
        scan_line(line, line_no, &mut entry, &mut depth).map_err(|k| err(line_no, k))?;
        if depth == 0 {
            if let Some(e) = entry.take() {
                let at = e.line;
                loader.entry(&e).map_err(|k| err(at, k))?;
            }
        }
    }
    if depth > 0 {
        let at = entry.as_ref().map_or(line_no, |e| e.line);
        return Err(err(at, TextErrorKind::UnterminatedParen));
    }
    loader.finish(configure)
}

/// Split one physical line into tokens, appending to the entry in progress (starting one when the first token or
/// parenthesis appears).
fn scan_line(
    line: &[u8],
    line_no: usize,
    entry: &mut Option<Entry>,
    depth: &mut usize,
) -> Result<(), TextErrorKind> {
    let starts_blank = matches!(line.first(), Some(b' ' | b'\t'));
    let mut i = 0usize;
    while let Some(&b) = line.get(i) {
        match b {
            b' ' | b'\t' => i += 1,
            b';' => break,
            b'(' => {
                start_entry(entry, line_no, starts_blank);
                if *depth > 0 {
                    return Err(TextErrorKind::NestedParen);
                }
                *depth += 1;
                i += 1;
            }
            b')' => {
                if *depth == 0 {
                    return Err(TextErrorKind::UnbalancedParen);
                }
                *depth -= 1;
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                let mut j = start;
                let end = loop {
                    match line.get(j) {
                        None => return Err(TextErrorKind::UnterminatedString),
                        Some(b'"') => break j,
                        Some(b'\\') => j += 2,
                        Some(_) => j += 1,
                    }
                };
                let raw = line.get(start..end).unwrap_or_default();
                push_token(entry, line_no, starts_blank, raw, true)?;
                i = end + 1;
            }
            _ => {
                let mut j = i;
                while let Some(&c) = line.get(j) {
                    match c {
                        b' ' | b'\t' | b';' | b'(' | b')' | b'"' => break,
                        b'\\' => j += 2,
                        _ => j += 1,
                    }
                }
                let end = j.min(line.len());
                let raw = line.get(i..end).unwrap_or_default();
                push_token(entry, line_no, starts_blank, raw, false)?;
                i = end;
            }
        }
    }
    Ok(())
}

fn start_entry(entry: &mut Option<Entry>, line_no: usize, blank_owner: bool) {
    if entry.is_none() {
        *entry = Some(Entry {
            line: line_no,
            lines: 1,
            blank_owner,
            tokens: Vec::new(),
        });
    }
}

fn push_token(
    entry: &mut Option<Entry>,
    line_no: usize,
    starts_blank: bool,
    raw: &[u8],
    quoted: bool,
) -> Result<(), TextErrorKind> {
    if raw.iter().copied().any(is_control) {
        return Err(TextErrorKind::InvalidByte);
    }
    start_entry(entry, line_no, starts_blank);
    if let Some(e) = entry.as_mut() {
        if e.tokens.len() >= MAX_ENTRY_TOKENS {
            return Err(TextErrorKind::TooManyTokens);
        }
        e.tokens.push(Token {
            raw: raw.to_vec(),
            quoted,
        });
    }
    Ok(())
}

/// Decodes one escape at the start of `s` (which begins with `\`). Returns the octet and the octets consumed.
fn escape(s: &[u8]) -> Option<(u8, usize)> {
    let next = *s.get(1)?;
    if next.is_ascii_digit() {
        let d = |k: usize| {
            s.get(k)
                .filter(|c| c.is_ascii_digit())
                .map(|c| u32::from(c - b'0'))
        };
        let v = d(1)? * 100 + d(2)? * 10 + d(3)?;
        Some((u8::try_from(v).ok()?, 4))
    } else {
        Some((next, 2))
    }
}

/// A name token to a name, completing a relative one with `origin`.
fn name_from(tok: &Token, origin: Option<&Name>) -> Result<Name, TextErrorKind> {
    let bad = |p| TextErrorKind::BadName(p);
    if tok.quoted {
        return Err(bad(NameProblem::Quoted));
    }
    let raw = tok.raw.as_slice();
    if raw == b"@" {
        return origin.cloned().ok_or(TextErrorKind::NoOrigin);
    }
    if raw == b"." {
        return Ok(Name::root());
    }
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut absolute = false;
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        match b {
            b'\\' => {
                let (v, n) = escape(raw.get(i..).unwrap_or_default())
                    .ok_or_else(|| bad(NameProblem::BadEscape))?;
                cur.push(v);
                i += n;
                absolute = false;
            }
            b'.' => {
                if cur.is_empty() {
                    return Err(bad(NameProblem::EmptyLabel));
                }
                labels.push(std::mem::take(&mut cur));
                absolute = true;
                i += 1;
            }
            _ => {
                cur.push(b);
                absolute = false;
                i += 1;
            }
        }
    }
    if !cur.is_empty() {
        labels.push(cur);
    }
    let tail = if absolute {
        None
    } else {
        Some(origin.ok_or(TextErrorKind::NoOrigin)?)
    };
    let own = labels.iter().map(Vec::as_slice);
    Name::from_labels(own.chain(tail.into_iter().flat_map(Name::labels))).map_err(|e| {
        bad(match e {
            WireError::LabelTooLong => NameProblem::LabelTooLong,
            WireError::NameTooLong => NameProblem::NameTooLong,
            _ => NameProblem::EmptyLabel,
        })
    })
}

fn all_digits(raw: &[u8]) -> bool {
    !raw.is_empty() && raw.iter().all(u8::is_ascii_digit)
}

/// Decimal digits to a number, saturating at `u64::MAX`.
fn digits_value(raw: &[u8]) -> u64 {
    raw.iter().fold(0u64, |acc, &b| {
        acc.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    })
}

fn ttl_from(tok: &Token) -> Result<u32, TextErrorKind> {
    if tok.quoted || !all_digits(&tok.raw) {
        return Err(TextErrorKind::BadTtl);
    }
    u32::try_from(digits_value(&tok.raw))
        .ok()
        .filter(|&v| v <= Ttl::MAX)
        .ok_or(TextErrorKind::TtlOutOfRange)
}

fn number<T: TryFrom<u64>>(tok: Option<&Token>, field: &'static str) -> Result<T, TextErrorKind> {
    let tok = tok.ok_or(TextErrorKind::MissingRdata(field))?;
    if tok.quoted || !all_digits(&tok.raw) {
        return Err(TextErrorKind::BadNumber(field));
    }
    T::try_from(digits_value(&tok.raw)).map_err(|_| TextErrorKind::BadNumber(field))
}

/// At most 24 characters of a token, for an error message.
fn shown(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw).chars().take(24).collect()
}

fn is_class(raw: &[u8]) -> bool {
    let upper = raw.to_ascii_uppercase();
    matches!(
        upper.as_slice(),
        b"IN" | b"CS" | b"CH" | b"HS" | b"NONE" | b"ANY"
    ) || upper.strip_prefix(b"CLASS").is_some_and(all_digits)
}

impl Loader {
    fn entry(&mut self, e: &Entry) -> Result<(), TextErrorKind> {
        let Some(first) = e.tokens.first() else {
            return Ok(());
        };
        if !e.blank_owner && !first.quoted && first.raw.first() == Some(&b'$') {
            return self.directive(e);
        }
        self.record(e)
    }

    fn directive(&mut self, e: &Entry) -> Result<(), TextErrorKind> {
        let mut it = e.tokens.iter();
        let head = it.next().map(|t| t.raw.to_ascii_uppercase());
        let operand = it.next();
        let extra = it.next().is_some();
        match head.as_deref() {
            Some(b"$ORIGIN") => {
                let tok = operand.ok_or(TextErrorKind::MissingOperand)?;
                if extra {
                    return Err(TextErrorKind::TrailingTokens);
                }
                let name = name_from(tok, self.origin.as_ref())?;
                if self.zone_origin.is_none() {
                    self.zone_origin = Some(name.clone());
                }
                self.origin = Some(name);
                Ok(())
            }
            Some(b"$TTL") => {
                let tok = operand.ok_or(TextErrorKind::MissingOperand)?;
                if extra {
                    return Err(TextErrorKind::TrailingTokens);
                }
                self.last_ttl = Some(ttl_from(tok)?);
                self.dollar_ttl = true;
                Ok(())
            }
            Some(h @ (b"$INCLUDE" | b"$GENERATE")) => {
                Err(TextErrorKind::UnsupportedDirective(shown(h)))
            }
            other => Err(TextErrorKind::UnknownDirective(shown(
                other.unwrap_or_default(),
            ))),
        }
    }

    fn record(&mut self, e: &Entry) -> Result<(), TextErrorKind> {
        if self.zone_origin.is_none() {
            return Err(TextErrorKind::NoOrigin);
        }
        let mut idx = 0usize;
        let owner = if e.blank_owner {
            self.last_owner
                .clone()
                .ok_or(TextErrorKind::NoPreviousOwner)?
        } else {
            idx = 1;
            let tok = e
                .tokens
                .first()
                .ok_or(TextErrorKind::MissingRdata("owner"))?;
            name_from(tok, self.origin.as_ref())?
        };
        let mut ttl: Option<u32> = None;
        let mut seen_class = false;
        let rtype = loop {
            let tok = e
                .tokens
                .get(idx)
                .ok_or(TextErrorKind::MissingRdata("type"))?;
            idx += 1;
            if tok.quoted {
                return Err(TextErrorKind::UnsupportedType(shown(&tok.raw)));
            }
            if ttl.is_none() && tok.raw.first().is_some_and(u8::is_ascii_digit) {
                ttl = Some(ttl_from(tok)?);
            } else if !seen_class && is_class(&tok.raw) {
                // `CLASS1` is IN written generically (RFC 3597 5).
                if !tok.raw.eq_ignore_ascii_case(b"IN") && !tok.raw.eq_ignore_ascii_case(b"CLASS1")
                {
                    return Err(TextErrorKind::UnsupportedClass(shown(&tok.raw)));
                }
                seen_class = true;
            } else {
                break tok;
            }
        };
        let ttl = ttl.or(self.last_ttl).ok_or(TextErrorKind::NoTtl)?;
        let rest = e.tokens.get(idx..).unwrap_or_default();
        let rdata = self.rdata(&rtype.raw, rest)?;
        if self.records.len() >= MAX_RECORDS {
            return Err(TextErrorKind::TooManyRecords);
        }
        if !self.dollar_ttl {
            self.last_ttl = Some(ttl);
        }
        self.last_owner = Some(owner.clone());
        self.records.push((owner, ttl, rdata));
        self.lines.push(e.line);
        Ok(())
    }

    fn rdata(&self, rtype: &[u8], rest: &[Token]) -> Result<Rdata, TextErrorKind> {
        let origin = self.origin.as_ref();
        let mut upper = rtype.to_ascii_uppercase();
        let code = type_number(&upper)?;
        if let Some(c) = code {
            if refused_type(Type(c)) {
                return Err(TextErrorKind::RefusedType(c));
            }
            if let Some(m) = mnemonic(c) {
                // `TYPE1` is `A` (RFC 3597 5): the same type-specific text follows.
                upper = m.to_vec();
            }
        }
        if rest
            .first()
            .is_some_and(|t| !t.quoted && t.raw == GENERIC_MARKER)
        {
            let c = code.ok_or_else(|| TextErrorKind::UnsupportedType(shown(rtype)))?;
            return generic_rdata(c, rest.get(1..).unwrap_or_default());
        }
        let mut it = rest.iter();
        let single_name = |it: &mut std::slice::Iter<'_, Token>| {
            name_from(
                it.next()
                    .ok_or(TextErrorKind::MissingRdata("domain name"))?,
                origin,
            )
        };
        let rdata = match upper.as_slice() {
            b"A" => {
                let t = it.next().ok_or(TextErrorKind::MissingRdata("address"))?;
                let s = std::str::from_utf8(&t.raw).map_err(|_| TextErrorKind::BadAddress)?;
                Rdata::A(Ipv4Addr::from_str(s).map_err(|_| TextErrorKind::BadAddress)?)
            }
            b"AAAA" => {
                let t = it.next().ok_or(TextErrorKind::MissingRdata("address"))?;
                let s = std::str::from_utf8(&t.raw).map_err(|_| TextErrorKind::BadAddress)?;
                Rdata::Aaaa(Ipv6Addr::from_str(s).map_err(|_| TextErrorKind::BadAddress)?)
            }
            b"NS" => Rdata::Ns(single_name(&mut it)?),
            b"CNAME" => Rdata::Cname(single_name(&mut it)?),
            b"PTR" => Rdata::Ptr(single_name(&mut it)?),
            b"MX" => Rdata::Mx {
                preference: number(it.next(), "MX preference")?,
                exchange: single_name(&mut it)?,
            },
            b"SOA" => Rdata::Soa(Soa {
                mname: single_name(&mut it)?,
                rname: single_name(&mut it)?,
                serial: number(it.next(), "SOA serial")?,
                refresh: number(it.next(), "SOA refresh")?,
                retry: number(it.next(), "SOA retry")?,
                expire: number(it.next(), "SOA expire")?,
                minimum: number(it.next(), "SOA minimum")?,
            }),
            b"TXT" => {
                let mut strings = Vec::new();
                for t in it.by_ref() {
                    strings.push(txt_string(&t.raw)?);
                }
                if strings.is_empty() {
                    return Err(TextErrorKind::MissingRdata("character-string"));
                }
                Rdata::Txt(strings)
            }
            b"SRV" => Rdata::Srv {
                priority: number(it.next(), "SRV priority")?,
                weight: number(it.next(), "SRV weight")?,
                port: number(it.next(), "SRV port")?,
                target: single_name(&mut it)?,
            },
            b"TLSA" => Rdata::Tlsa {
                usage: number(it.next(), "TLSA certificate usage")?,
                selector: number(it.next(), "TLSA selector")?,
                matching: number(it.next(), "TLSA matching type")?,
                data: association_data(it.by_ref())?,
            },
            _ => return Err(TextErrorKind::UnsupportedType(shown(rtype))),
        };
        if it.next().is_some() {
            return Err(TextErrorKind::TrailingTokens);
        }
        Ok(rdata)
    }

    fn finish(self, configure: impl FnOnce(ZoneBuilder) -> ZoneBuilder) -> Result<Zone, TextError> {
        let Self {
            zone_origin,
            records,
            lines,
            ..
        } = self;
        let Some(origin) = zone_origin else {
            return Err(TextError {
                line: 0,
                kind: TextErrorKind::NoOrigin,
            });
        };
        let mut builder = configure(Zone::builder(origin));
        let configured = builder.len();
        for (owner, ttl, rdata) in records {
            builder = builder.add(owner, ttl, rdata);
        }
        // The builder says which record it refused; `lines` is in the same order.
        builder.build_located().map_err(|(ze, at)| TextError {
            line: at
                .and_then(|i| lines.get(i.checked_sub(configured)?).copied())
                .unwrap_or(0),
            kind: TextErrorKind::Zone(ze),
        })
    }
}

/// The token that opens generic RDATA (RFC 3597 5): a backslash and a hash sign.
const GENERIC_MARKER: &[u8] = b"\\#";

/// The most octets RDATA can hold (a 16-bit RDLENGTH).
const MAX_RDATA: usize = 65_535;

/// The type number a type token stands for: `TYPEnnn` (RFC 3597 5), or one of the mnemonics this parser knows.
fn type_number(upper: &[u8]) -> Result<Option<u16>, TextErrorKind> {
    if let Some(digits) = upper.strip_prefix(b"TYPE") {
        if !all_digits(digits) {
            return Ok(None);
        }
        return u16::try_from(digits_value(digits))
            .map(Some)
            .map_err(|_| TextErrorKind::BadNumber("type"));
    }
    Ok(match upper {
        b"A" => Some(1),
        b"NS" => Some(2),
        b"CNAME" => Some(5),
        b"SOA" => Some(6),
        b"PTR" => Some(12),
        b"MX" => Some(15),
        b"TXT" => Some(16),
        b"AAAA" => Some(28),
        b"SRV" => Some(33),
        b"TLSA" => Some(52),
        _ => None,
    })
}

/// The mnemonic of a type with type-specific text here.
const fn mnemonic(code: u16) -> Option<&'static [u8]> {
    Some(match code {
        1 => b"A",
        2 => b"NS",
        5 => b"CNAME",
        6 => b"SOA",
        12 => b"PTR",
        15 => b"MX",
        16 => b"TXT",
        28 => b"AAAA",
        33 => b"SRV",
        52 => b"TLSA",
        _ => return None,
    })
}

/// RDATA in the generic form (RFC 3597 5): `words` follow the `\#` token, a decimal length and then hex words, each of
/// an even number of digits. A known type becomes its typed RDATA (RFC 3597 5, last paragraph but one).
fn generic_rdata(code: u16, words: &[Token]) -> Result<Rdata, TextErrorKind> {
    let declared: u16 = number(words.first(), "generic length")?;
    let mut data: Vec<u8> = Vec::new();
    for w in words.get(1..).unwrap_or_default() {
        if w.quoted {
            return Err(TextErrorKind::BadHex);
        }
        if data.len() + w.raw.len().div_ceil(2) > MAX_RDATA {
            return Err(TextErrorKind::GenericTooLong);
        }
        // an odd word ends in a chunk of one digit, which `hex_digit` refuses.
        for pair in w.raw.chunks(2) {
            let hi = hex_digit(pair.first().copied())?;
            let lo = hex_digit(pair.get(1).copied())?;
            data.push(hi << 4 | lo);
        }
    }
    if data.len() != usize::from(declared) {
        return Err(TextErrorKind::GenericLengthMismatch {
            declared: usize::from(declared),
            actual: data.len(),
        });
    }
    typed_rdata(code, data)
}

fn hex_digit(b: Option<u8>) -> Result<u8, TextErrorKind> {
    match b {
        Some(c @ b'0'..=b'9') => Ok(c - b'0'),
        Some(c @ b'a'..=b'f') => Ok(c - b'a' + 10),
        Some(c @ b'A'..=b'F') => Ok(c - b'A' + 10),
        _ => Err(TextErrorKind::BadHex),
    }
}

/// TLSA certificate association data: hex in one or more words. Whitespace may split an octet (RFC 6698 2.2), so the
/// words are joined before they are paired.
fn association_data<'a>(words: impl Iterator<Item = &'a Token>) -> Result<Vec<u8>, TextErrorKind> {
    let mut digits = Vec::new();
    for w in words {
        if w.quoted {
            return Err(TextErrorKind::BadHex);
        }
        digits.extend_from_slice(&w.raw);
    }
    if digits.is_empty() {
        return Err(TextErrorKind::MissingRdata("certificate association data"));
    }
    digits
        .chunks(2)
        .map(|pair| {
            let hi = hex_digit(pair.first().copied())?;
            let lo = hex_digit(pair.get(1).copied())?;
            Ok(hi << 4 | lo)
        })
        .collect()
}

/// An uncompressed wire-format name at `*pos`. There is no message for a compression pointer to point into.
fn wire_name(data: &[u8], pos: &mut usize) -> Result<Name, TextErrorKind> {
    let bad = || TextErrorKind::BadRdata("domain name");
    let mut labels: Vec<&[u8]> = Vec::new();
    loop {
        let len = usize::from(*data.get(*pos).ok_or_else(bad)?);
        *pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            // a pointer (0xC0) or a reserved label type (RFC 1035 4.1.4, RFC 6891 5).
            return Err(bad());
        }
        let label = data.get(*pos..*pos + len).ok_or_else(bad)?;
        labels.push(label);
        *pos += len;
    }
    Name::from_labels(labels).map_err(|_| bad())
}

/// The typed RDATA of a generic-form record: the structured types this crate knows, else opaque.
fn typed_rdata(code: u16, data: Vec<u8>) -> Result<Rdata, TextErrorKind> {
    let mut pos = 0usize;
    let exact = |pos: usize, what| {
        if pos == data.len() {
            Ok(())
        } else {
            Err(TextErrorKind::BadRdata(what))
        }
    };
    Ok(match code {
        1 => {
            let o =
                <[u8; 4]>::try_from(data.as_slice()).map_err(|_| TextErrorKind::BadRdata("A"))?;
            Rdata::A(Ipv4Addr::from(o))
        }
        28 => {
            let o = <[u8; 16]>::try_from(data.as_slice())
                .map_err(|_| TextErrorKind::BadRdata("AAAA"))?;
            Rdata::Aaaa(Ipv6Addr::from(o))
        }
        2 | 5 | 12 => {
            let name = wire_name(&data, &mut pos)?;
            exact(
                pos,
                if code == 2 {
                    "NS"
                } else if code == 5 {
                    "CNAME"
                } else {
                    "PTR"
                },
            )?;
            match code {
                2 => Rdata::Ns(name),
                5 => Rdata::Cname(name),
                _ => Rdata::Ptr(name),
            }
        }
        3 | 4 | 7 | 8 | 9 | 14 => {
            let arity = if code == Type::MINFO.0 { 2 } else { 1 };
            let mut names = Vec::with_capacity(arity);
            for _ in 0..arity {
                names.push(wire_name(&data, &mut pos)?);
            }
            exact(pos, "names")?;
            Rdata::Names {
                rtype: Type(code),
                names,
            }
        }
        15 => {
            let b = data.get(..2).ok_or(TextErrorKind::BadRdata("MX"))?;
            let preference = u16::from_be_bytes([b[0], b[1]]);
            pos = 2;
            let exchange = wire_name(&data, &mut pos)?;
            exact(pos, "MX")?;
            Rdata::Mx {
                preference,
                exchange,
            }
        }
        6 => {
            let mname = wire_name(&data, &mut pos)?;
            let rname = wire_name(&data, &mut pos)?;
            let tail = data.get(pos..).unwrap_or_default();
            let mut v = [0u32; 5];
            if tail.len() != 20 {
                return Err(TextErrorKind::BadRdata("SOA"));
            }
            for (slot, c) in v.iter_mut().zip(tail.chunks_exact(4)) {
                *slot = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
            }
            Rdata::Soa(Soa {
                mname,
                rname,
                serial: v[0],
                refresh: v[1],
                retry: v[2],
                expire: v[3],
                minimum: v[4],
            })
        }
        16 => txt_rdata(&data)?,
        33 | 52 => mail_rdata(code, &data)?,
        _ => Rdata::Unknown {
            rtype: Type(code),
            data,
        },
    })
}

/// The TXT RDATA of a generic-form record: one or more character-strings.
fn txt_rdata(data: &[u8]) -> Result<Rdata, TextErrorKind> {
    let bad = TextErrorKind::BadRdata("TXT");
    let mut pos = 0usize;
    let mut strings = Vec::new();
    while pos < data.len() {
        let l = usize::from(data[pos]);
        pos += 1;
        strings.push(data.get(pos..pos + l).ok_or_else(|| bad.clone())?.to_vec());
        pos += l;
    }
    if strings.is_empty() {
        return Err(bad);
    }
    Ok(Rdata::Txt(strings))
}

/// The SRV (33) or TLSA (52) RDATA of a generic-form record. A TLSA may have no association data here, as on the wire:
/// its own text form cannot say that, so this is the one way to write it.
fn mail_rdata(code: u16, data: &[u8]) -> Result<Rdata, TextErrorKind> {
    match (code, data) {
        (52, [usage, selector, matching, rest @ ..]) => Ok(Rdata::Tlsa {
            usage: *usage,
            selector: *selector,
            matching: *matching,
            data: rest.to_vec(),
        }),
        (33, [p0, p1, w0, w1, port0, port1, ..]) => {
            let mut pos = 6;
            let target = wire_name(data, &mut pos)?;
            if pos != data.len() {
                return Err(TextErrorKind::BadRdata("SRV"));
            }
            Ok(Rdata::Srv {
                priority: u16::from_be_bytes([*p0, *p1]),
                weight: u16::from_be_bytes([*w0, *w1]),
                port: u16::from_be_bytes([*port0, *port1]),
                target,
            })
        }
        (33, _) => Err(TextErrorKind::BadRdata("SRV")),
        _ => Err(TextErrorKind::BadRdata("TLSA")),
    }
}

/// One TXT character-string: the token with its escapes resolved.
fn txt_string(raw: &[u8]) -> Result<Vec<u8>, TextErrorKind> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while let Some(&b) = raw.get(i) {
        if b == b'\\' {
            let (v, n) =
                escape(raw.get(i..).unwrap_or_default()).ok_or(TextErrorKind::BadEscape)?;
            out.push(v);
            i += n;
        } else {
            out.push(b);
            i += 1;
        }
    }
    if out.len() > 255 {
        return Err(TextErrorKind::TxtStringTooLong);
    }
    Ok(out)
}
