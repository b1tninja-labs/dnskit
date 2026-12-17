//! Reading a message from the command line, a file, or standard input, with every size capped before it is used.

use std::fs::File;
use std::io::Read;

use crate::CliError;

/// The most octets a DNS message can have: a 16-bit TCP length cannot say more (RFC 1035 4.2.2).
pub const MAX_MESSAGE: usize = 65_535;

/// The most hex text accepted: two digits per octet plus generous whitespace.
pub const MAX_HEX_TEXT: usize = 4 * MAX_MESSAGE;

/// Decode hex text. ASCII whitespace between digits is ignored; anything else that is not a hex digit is an error.
pub fn parse_hex(text: &str) -> Result<Vec<u8>, CliError> {
    if text.len() > MAX_HEX_TEXT {
        return Err(CliError::Input(format!(
            "hex input is {} characters; the limit is {MAX_HEX_TEXT}",
            text.len()
        )));
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut high: Option<u8> = None;
    for (i, b) in text.bytes().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let Some(d) = char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
        else {
            return Err(CliError::Input(format!(
                "not a hex digit at character {}",
                i + 1
            )));
        };
        match high.take() {
            None => high = Some(d),
            Some(h) => out.push((h << 4) | d),
        }
    }
    if high.is_some() {
        return Err(CliError::Input("odd number of hex digits".into()));
    }
    check_len(out.len())?;
    Ok(out)
}

fn check_len(n: usize) -> Result<(), CliError> {
    if n > MAX_MESSAGE {
        Err(CliError::Input(format!(
            "input is {n} octets; a DNS message is at most {MAX_MESSAGE}"
        )))
    } else {
        Ok(())
    }
}

/// Read at most `cap + 1` octets from `r`, so that an over-long source is noticed without being read to the end.
fn read_capped(r: &mut dyn Read, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
    r.take(limit).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Whether `path` names a Windows device (`CON`, `NUL`, `AUX`, `PRN`, `COM1` to `COM9`, `LPT1` to `LPT9`), which
/// Windows opens as the device whatever its directory or extension. Opening one can block for ever, so `@path`
/// refuses it. Only Windows treats these names so; elsewhere they are ordinary file names.
fn is_windows_device(path: &str) -> bool {
    let last = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let stem = last.split('.').next().unwrap_or(last).trim_end_matches(' ');
    let up = stem.to_ascii_uppercase();
    matches!(
        up.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || (up.len() == 4
        && (up.starts_with("COM") || up.starts_with("LPT"))
        && matches!(up.as_bytes()[3], b'1'..=b'9'))
}

/// Refuse a Windows device name given as a file, on Windows only.
fn refuse_device(path: &str) -> Result<(), CliError> {
    if cfg!(windows) && is_windows_device(path) {
        return Err(CliError::Input(format!(
            "`{path}` is a Windows device name, not a file; use `-` to read standard input"
        )));
    }
    Ok(())
}

/// Read a whole file of at most `cap` octets. One octet more than `cap` is read to notice an over-long file, so a huge
/// file or an endless device is never read to the end.
pub fn read_file_capped(path: &str, cap: usize, what: &str) -> Result<Vec<u8>, CliError> {
    refuse_device(path)?;
    let mut f =
        File::open(path).map_err(|e| CliError::Input(format!("cannot open `{path}`: {e}")))?;
    let bytes = read_capped(&mut f, cap)
        .map_err(|e| CliError::Input(format!("cannot read `{path}`: {e}")))?;
    if bytes.len() > cap {
        return Err(CliError::Input(format!(
            "{what} `{path}` is larger than {cap} octets"
        )));
    }
    Ok(bytes)
}

/// Resolve `<hex | @file | ->` to message octets.
pub fn read_source(spec: &str, stdin: &mut dyn Read) -> Result<Vec<u8>, CliError> {
    if spec == "-" {
        let raw = read_capped(stdin, MAX_HEX_TEXT)
            .map_err(|e| CliError::Input(format!("cannot read standard input: {e}")))?;
        let text = String::from_utf8(raw)
            .map_err(|_| CliError::Input("standard input is not hex text".into()))?;
        return parse_hex(&text);
    }
    if let Some(path) = spec.strip_prefix('@') {
        refuse_device(path)?;
        let mut f =
            File::open(path).map_err(|e| CliError::Input(format!("cannot open `{path}`: {e}")))?;
        let bytes = read_capped(&mut f, MAX_MESSAGE)
            .map_err(|e| CliError::Input(format!("cannot read `{path}`: {e}")))?;
        check_len(bytes.len())?;
        return Ok(bytes);
    }
    parse_hex(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_accepts_case_and_whitespace() {
        assert_eq!(
            parse_hex("0aFf 10\n\t01").unwrap(),
            [0x0a, 0xff, 0x10, 0x01]
        );
        assert_eq!(parse_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn hex_rejects_garbage() {
        for bad in ["zz", "123", "12 3", "0x12", "12,34", "é1", "12\u{0}0"] {
            assert!(
                matches!(parse_hex(bad), Err(CliError::Input(_))),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn hex_is_capped() {
        let ok = "00".repeat(MAX_MESSAGE);
        assert_eq!(parse_hex(&ok).unwrap().len(), MAX_MESSAGE);
        let too_many = "00".repeat(MAX_MESSAGE + 1);
        assert!(parse_hex(&too_many).is_err());
        let too_long_text = " ".repeat(MAX_HEX_TEXT + 1);
        assert!(parse_hex(&too_long_text).is_err());
    }

    #[test]
    fn capped_reader_stops_early() {
        let mut src = std::io::repeat(0).take(10_000_000);
        let got = read_capped(&mut src, 100).unwrap();
        assert_eq!(got.len(), 101);
    }

    #[test]
    fn missing_file_is_input_error() {
        let mut empty: &[u8] = b"";
        let e = read_source("@/no/such/file/anywhere", &mut empty).unwrap_err();
        assert!(matches!(e, CliError::Input(_)));
    }

    #[cfg(windows)]
    #[test]
    fn windows_device_names_are_refused_not_opened() {
        let mut empty: &[u8] = b"";
        for name in ["CON", "con", "NUL", "aux.txt", "COM1", "dir\\LPT9", "NUL "] {
            let e = read_source(&format!("@{name}"), &mut empty).unwrap_err();
            assert!(
                matches!(&e, CliError::Input(m) if m.contains("device")),
                "{name:?}: {e:?}"
            );
        }
    }

    #[test]
    fn device_name_check_is_exact() {
        for yes in [
            "CON",
            "nul",
            "Aux.hex",
            "COM9",
            "lpt1",
            "C:\\x\\PRN",
            "a/NUL.txt",
            "CONOUT$",
        ] {
            assert!(is_windows_device(yes), "{yes:?}");
        }
        for no in [
            "", "CONSOLE", "COM0", "COM10", "COMA", "LPT", "x.CON", "con1", "dir/", "my file",
        ] {
            assert!(!is_windows_device(no), "{no:?}");
        }
    }
}
