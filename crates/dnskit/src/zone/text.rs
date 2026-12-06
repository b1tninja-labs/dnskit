//! A subset of the RFC 1035 master-file format as zone input (row `zone.text`, owner decision D13).
//!
//! The text is turned into a [`Zone`] through [`Zone::builder`], so every rule of the model (apex SOA, CNAME
//! exclusivity, TTL range, no delegation) is enforced by the same code as for the Rust API. This module only reads
//! syntax, and refuses everything outside the subset with a line number.
//!
//! # The subset
//!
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
//! * RDATA for `SOA`, `NS`, `A`, `AAAA`, `CNAME`, `PTR`, `MX` and `TXT`. TXT strings are bare words or `"quoted"`
//!   strings with `\"`, `\\`, `\DDD` and `\X` escapes; a quoted string must close on its own line.
//!
//! Refused with a typed [`TextErrorKind`]: `$INCLUDE`, `$GENERATE`, any other `$` directive, any other type or class,
//! TTL units, nested parentheses and a TTL over 2147483647. The erratum 563 line in RFC 1035 5.1 ("of the root.") is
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

use super::{Zone, ZoneError, ZoneErrorKind};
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
            write!(f, "zone: {:?}", self.kind)
        } else {
            write!(f, "line {}: {:?}", self.line, self.kind)
        }
    }
}

impl std::error::Error for TextError {}

/// Load a zone from master-file text; the origin is the first `$ORIGIN`.
///
/// # Errors
/// A [`TextError`] for the first problem found.
pub fn parse(text: &[u8]) -> Result<Zone, TextError> {
    load(text, None)
}

/// Load a zone from master-file text with a caller-supplied origin (RFC 1035 5.1: "an argument to the master file
/// loading routine"). `$ORIGIN` lines still change how relative names are completed.
///
/// # Errors
/// A [`TextError`] for the first problem found.
pub fn parse_with_origin(text: &[u8], origin: &Name) -> Result<Zone, TextError> {
    load(text, Some(origin.clone()))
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

fn load(text: &[u8], origin: Option<Name>) -> Result<Zone, TextError> {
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
    loader.finish()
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
    if !absolute {
        let origin = origin.ok_or(TextErrorKind::NoOrigin)?;
        labels.extend(origin.labels().map(<[u8]>::to_vec));
    }
    Name::from_labels(labels).map_err(|e| {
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
                if !tok.raw.eq_ignore_ascii_case(b"IN") {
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
        let upper = rtype.to_ascii_uppercase();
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
            _ => return Err(TextErrorKind::UnsupportedType(shown(rtype))),
        };
        if it.next().is_some() {
            return Err(TextErrorKind::TrailingTokens);
        }
        Ok(rdata)
    }

    fn finish(self) -> Result<Zone, TextError> {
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
        let mut builder = Zone::builder(origin);
        let mut index: Vec<(Name, Type, usize)> = Vec::with_capacity(records.len());
        for ((owner, ttl, rdata), line) in records.into_iter().zip(lines) {
            index.push((owner.clone(), rdata.rtype(), line));
            builder = builder.add(owner, ttl, rdata);
        }
        builder.build().map_err(|ze| {
            // A conflict is found at the later of the clashing records; the rest at the first that matches.
            let later = matches!(
                ze.kind,
                ZoneErrorKind::MultipleSoa
                    | ZoneErrorKind::MultipleCname
                    | ZoneErrorKind::DuplicateRecord
                    | ZoneErrorKind::TtlMismatch { .. }
            );
            let mut hits = index
                .iter()
                .filter(|(o, t, _)| *o == ze.owner && *t == ze.rtype)
                .map(|&(_, _, l)| l);
            let line = if later { hits.next_back() } else { hits.next() };
            TextError {
                line: line.unwrap_or(0),
                kind: TextErrorKind::Zone(ze),
            }
        })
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
