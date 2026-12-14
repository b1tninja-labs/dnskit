//! Printing a decoded message. Pure functions from bytes to text, so the tests do not need a process.

use std::fmt::Write as _;

use dnskit::wire::{Edns, Header, Message, Name, Rdata, Record, Ttl, Type};

use crate::CliError;

/// A name in presentation form: labels joined by dots, a trailing dot, `\.` and `\\` escaped and any octet outside
/// printable ASCII written as `\DDD` (RFC 1035 5.1).
pub fn name_text(name: &Name) -> String {
    if name.is_root() {
        return ".".into();
    }
    let mut s = String::new();
    for label in name.labels() {
        for &b in label {
            match b {
                b'.' | b'\\' => {
                    s.push('\\');
                    s.push(char::from(b));
                }
                0x21..=0x7e => s.push(char::from(b)),
                _ => {
                    let _ = write!(s, "\\{b:03}");
                }
            }
        }
        s.push('.');
    }
    s
}

fn type_text(t: Type) -> String {
    t.mnemonic()
        .map_or_else(|| format!("TYPE{}", t.0), str::to_string)
}

fn txt_text(parts: &[Vec<u8>]) -> String {
    let mut s = String::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push('"');
        for &b in p {
            match b {
                b'"' | b'\\' => {
                    s.push('\\');
                    s.push(char::from(b));
                }
                0x20..=0x7e => s.push(char::from(b)),
                _ => {
                    let _ = write!(s, "\\{b:03}");
                }
            }
        }
        s.push('"');
    }
    s
}

fn hex(data: &[u8]) -> String {
    data.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn rdata_text(r: &Rdata) -> String {
    match r {
        Rdata::A(a) => a.to_string(),
        Rdata::Aaaa(a) => a.to_string(),
        Rdata::Ns(n) | Rdata::Cname(n) | Rdata::Ptr(n) => name_text(n),
        Rdata::Mx {
            preference,
            exchange,
        } => format!("{preference} {}", name_text(exchange)),
        Rdata::Soa(s) => format!(
            "{} {} {} {} {} {} {}",
            name_text(&s.mname),
            name_text(&s.rname),
            s.serial,
            s.refresh,
            s.retry,
            s.expire,
            s.minimum
        ),
        Rdata::Txt(parts) => txt_text(parts),
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => format!("{priority} {weight} {port} {}", name_text(target)),
        Rdata::Tlsa {
            usage,
            selector,
            matching,
            data,
        } => {
            if data.is_empty() {
                // TLSA text needs association data (RFC 6698 2.2), so this is written generically (RFC 3597 5).
                format!("\\# 3 {}", hex(&[*usage, *selector, *matching]))
            } else {
                format!("{usage} {selector} {matching} {}", hex(data))
            }
        }
        Rdata::Names { names, .. } => names.iter().map(name_text).collect::<Vec<_>>().join(" "),
        Rdata::Opt(opts) => format!("; {} option(s)", opts.len()),
        // RFC 3597 5: the generic presentation form.
        Rdata::Unknown { data, .. } => {
            if data.is_empty() {
                "\\# 0".into()
            } else {
                format!("\\# {} {}", data.len(), hex(data))
            }
        }
    }
}

fn ttl_text(t: Ttl) -> String {
    if t.is_valid() {
        t.get().to_string()
    } else {
        // The top bit is set: shown raw, flagged. A client reads it per RFC 8767 and caps it.
        format!("{}(high-bit)", t.get())
    }
}

fn record_line(r: &Record) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}",
        name_text(&r.name),
        ttl_text(r.ttl),
        r.class
            .mnemonic()
            .map_or_else(|| format!("CLASS{}", r.class.0), str::to_string),
        type_text(r.rtype()),
        rdata_text(&r.rdata)
    )
}

fn flags_text(h: &Header) -> String {
    let flags = [
        ("qr", h.qr),
        ("aa", h.aa),
        ("tc", h.tc),
        ("rd", h.rd),
        ("ra", h.ra),
        ("z", h.z),
        ("ad", h.ad),
        ("cd", h.cd),
    ];
    let set: Vec<&str> = flags
        .iter()
        .filter(|(_, on)| *on)
        .map(|(n, _)| *n)
        .collect();
    if set.is_empty() {
        "(none)".into()
    } else {
        set.join(" ")
    }
}

fn edns_text(e: &Edns) -> String {
    let mut s = format!(
        ";; EDNS: version {}, udp {}, extended-rcode {}, flags 0x{:04x}{}\n",
        e.version,
        e.udp_payload,
        e.extended_rcode,
        e.flags,
        if e.dnssec_ok() { " (do)" } else { "" }
    );
    for o in &e.options {
        let name = o
            .code
            .mnemonic()
            .map_or_else(|| format!("OPTION{}", o.code.0), str::to_string);
        let _ = writeln!(
            s,
            ";;   option {name} ({}) len {} {}",
            o.code.0,
            o.data.len(),
            hex(&o.data)
        );
    }
    s
}

/// The whole report for one message, or the error that stopped decoding.
pub fn decode_report(bytes: &[u8]) -> Result<String, CliError> {
    let msg = Message::decode(bytes)
        .map_err(|e| CliError::Input(format!("malformed DNS message: {e}")))?;
    let edns = msg
        .edns()
        .map_err(|e| CliError::Input(format!("malformed DNS message: {e}")))?;
    Ok(report(&msg, edns.as_ref(), bytes.len()))
}

fn report(msg: &Message, edns: Option<&Edns>, len: usize) -> String {
    let h = &msg.header;
    let rcode = msg.rcode();
    let mut s = String::new();
    let _ = writeln!(
        s,
        ";; {len} octets, {}",
        if h.qr { "response" } else { "query" }
    );
    let _ = writeln!(
        s,
        ";; header: id=0x{:04x} ({}) opcode={} rcode={}",
        h.id,
        h.id,
        h.opcode
            .mnemonic()
            .map_or_else(|| format!("OPCODE{}", h.opcode.0), str::to_string),
        rcode
            .mnemonic()
            .map_or_else(|| format!("RCODE{}", rcode.0), str::to_string),
    );
    let _ = writeln!(s, ";; flags: {}", flags_text(h));
    let _ = writeln!(
        s,
        ";; counts: question={} answer={} authority={} additional={}",
        msg.questions.len(),
        msg.answers.len(),
        msg.authority.len(),
        msg.additional.len()
    );
    if let Some(e) = edns {
        s.push_str(&edns_text(e));
    }
    let _ = writeln!(s, ";; QUESTION");
    for q in &msg.questions {
        let _ = writeln!(
            s,
            "{}\t{}\t{}",
            name_text(&q.name),
            q.qclass
                .mnemonic()
                .map_or_else(|| format!("CLASS{}", q.qclass.0), str::to_string),
            type_text(q.qtype)
        );
    }
    for (title, section) in [
        ("ANSWER", &msg.answers),
        ("AUTHORITY", &msg.authority),
        ("ADDITIONAL", &msg.additional),
    ] {
        let _ = writeln!(s, ";; {title}");
        for r in section.iter().filter(|r| !matches!(r.rdata, Rdata::Opt(_))) {
            let _ = writeln!(s, "{}", record_line(r));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_escape_dots_backslashes_and_binary() {
        let n = Name::from_labels([&b"a.b"[..], b"c\\d", &[0x01, b'x', 0xff]]).unwrap();
        assert_eq!(name_text(&n), "a\\.b.c\\\\d.\\001x\\255.");
        assert_eq!(name_text(&Name::root()), ".");
    }

    #[test]
    fn query_report() {
        let bytes = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1, 3, b'w', b'w', b'w', 0, 0, 1, 0, 1, 0,
            0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0,
        ];
        let r = decode_report(&bytes).unwrap();
        assert!(
            r.contains("id=0x1234 (4660) opcode=Query rcode=NoError"),
            "{r}"
        );
        assert!(r.contains("flags: rd"), "{r}");
        assert!(
            r.contains("EDNS: version 0, udp 1232, extended-rcode 0, flags 0x8000 (do)"),
            "{r}"
        );
        assert!(r.contains("www.\tIN\tA"), "{r}");
    }

    #[test]
    fn errors_are_input_errors_not_panics() {
        for bad in [&[][..], &[0; 11], &[0; 12][..]] {
            // 12 zero octets is a valid empty query; shorter is not.
            let r = decode_report(bad);
            if bad.len() < 12 {
                assert!(matches!(r, Err(CliError::Input(_))));
            } else {
                assert!(r.is_ok());
            }
        }
        // A question whose name is a pointer to itself.
        let mut loopy = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        let e = decode_report(&loopy).unwrap_err();
        assert!(
            matches!(&e, CliError::Input(m) if m.contains("Pointer")),
            "{e:?}"
        );
        loopy.truncate(14);
        assert!(decode_report(&loopy).is_err());
    }

    #[test]
    fn srv_and_tlsa_are_written_in_their_own_form() {
        let record = |rdata| Record {
            name: Name::from_dotted("a.test").unwrap(),
            class: dnskit::wire::Class::IN,
            ttl: Ttl::from_wire(60),
            rdata,
        };
        let mut m = Message::default();
        m.header.qr = true;
        m.answers.push(record(Rdata::Srv {
            priority: 1,
            weight: 2,
            port: 25,
            target: Name::from_dotted("mail.test").unwrap(),
        }));
        m.answers.push(record(Rdata::Tlsa {
            usage: 3,
            selector: 1,
            matching: 1,
            data: vec![0xab, 0x01],
        }));
        let bytes = m
            .encode(&dnskit::wire::EncodeOptions::default())
            .unwrap()
            .bytes;
        let r = decode_report(&bytes).unwrap();
        assert!(r.contains("\tIN\tSRV\t1 2 25 mail.test."), "{r}");
        assert!(r.contains("\tIN\tTLSA\t3 1 1 ab01"), "{r}");
    }

    #[test]
    fn tlsa_without_association_data_is_written_in_generic_form() {
        // RFC 6698 2.2 has no text for empty data; RFC 3597 5 writes such RDATA as `\#`.
        let tlsa = Rdata::Tlsa {
            usage: 3,
            selector: 1,
            matching: 10,
            data: vec![],
        };
        assert_eq!(rdata_text(&tlsa), "\\# 3 03010a");
    }

    #[test]
    fn unknown_type_and_high_bit_ttl() {
        let mut m = Message::default();
        m.header.qr = true;
        m.answers.push(Record {
            name: Name::from_dotted("a.test").unwrap(),
            class: dnskit::wire::Class::IN,
            ttl: Ttl::from_wire(0x8000_0001),
            rdata: Rdata::Unknown {
                rtype: Type(65),
                data: vec![1, 2, 3],
            },
        });
        let bytes = m
            .encode(&dnskit::wire::EncodeOptions::default())
            .unwrap()
            .bytes;
        let r = decode_report(&bytes).unwrap();
        assert!(
            r.contains("2147483649(high-bit)\tIN\tTYPE65\t\\# 3 010203"),
            "{r}"
        );
    }
}
