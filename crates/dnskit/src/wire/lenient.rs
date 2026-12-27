//! The lenient reading of a message that an mDNS or DNS-SD receiver needs (ROADMAP `mdns.rdata`, decision D16).
//!
//! It is chosen by the call, never by the feature: [`Message::decode`] reads the same bytes the same way whether or not
//! `mdns` is on, because Cargo unifies features across a dependency graph. It differs in two places:
//!
//! - a TXT record with no octets reads as one empty string (RFC 6763 6.1);
//! - compressed names in NSEC, DNAME and KX RDATA are written out (RFC 6762 18.14), and the record stays
//!   [`Rdata::Unknown`](super::Rdata::Unknown). Where that fails the record keeps the octets received, as
//!   [`Message::decode`] would, so one record that cannot be read does not lose the message (RFC 6762 6.1).

use super::rdata::{Field, expand_fields};
use super::{Error, Message, Rdata, Type};

/// The layouts of the types RFC 6762 18.14 lists that [`Message::decode`] leaves opaque: DNAME (RFC 6672 2.1), KX
/// (RFC 2230 3.1) and NSEC (RFC 4034 4.1).
fn layout(t: Type) -> Option<&'static [Field]> {
    Some(match t.0 {
        36 => &[Field::Octets(2), Field::Name],
        39 => &[Field::Name],
        47 => &[Field::Name, Field::Rest],
        _ => return None,
    })
}

fn rdata(msg: &[u8], start: usize, len: usize, rtype: Type) -> Result<Rdata, Error> {
    if rtype == Type::TXT && len == 0 {
        return Ok(Rdata::Txt(vec![Vec::new()]));
    }
    if let Some(fields) = layout(rtype) {
        let end = start
            .checked_add(len)
            .filter(|&e| e <= msg.len())
            .ok_or(Error::RdataLengthOverrun)?;
        if let Ok(data) = expand_fields(msg, start, end, rtype, fields) {
            return Ok(Rdata::Unknown { rtype, data });
        }
    }
    Rdata::decode(msg, start, len, rtype)
}

impl Message {
    /// Decode a whole message as a multicast DNS or DNS-SD receiver reads it.
    ///
    /// # Errors
    /// Those of [`Message::decode`], less [`Error::EmptyTxt`] for a zero-length TXT RDATA.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "for the mdns module, which is not written yet")
    )]
    pub(crate) fn decode_mdns(buf: &[u8]) -> Result<Self, Error> {
        Self::decode_with(buf, rdata)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{EncodeOptions, Error, Message, Name, Rdata, Type};

    /// The offset of the first owner name, `host.local`, which the compressed names below point at.
    const FIRST: [u8; 2] = [0xC0, 12];
    const HOST_LOCAL: &[u8] = b"\x04host\x05local\x00";

    /// A response holding one record per `(type, rdata)`, the first owned by `host.local` written out.
    fn response(records: &[(u16, &[u8])]) -> Vec<u8> {
        let an = u16::try_from(records.len()).unwrap();
        let mut m = vec![0, 0, 0x84, 0, 0, 0];
        m.extend_from_slice(&an.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        for (i, (rtype, rdata)) in records.iter().enumerate() {
            m.extend_from_slice(if i == 0 { HOST_LOCAL } else { &FIRST });
            m.extend_from_slice(&rtype.to_be_bytes());
            m.extend_from_slice(&[0x80, 1, 0, 0, 0, 120]);
            m.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
            m.extend_from_slice(rdata);
        }
        m
    }

    fn opaque(rdata: &Rdata) -> &[u8] {
        match rdata {
            Rdata::Unknown { data, .. } => data,
            other => panic!("not opaque: {other:?}"),
        }
    }

    const A: (u16, &[u8]) = (1, &[192, 0, 2, 1]);
    const NSEC: u16 = 47;
    const DNAME: u16 = 39;
    const KX: u16 = 36;

    #[test]
    fn mdns_rdata_zero_length_txt_is_one_empty_string() {
        let bytes = response(&[A, (16, &[])]);
        let message = Message::decode_mdns(&bytes).unwrap();
        assert_eq!(message.answers.len(), 2);
        assert_eq!(message.answers[1].rdata, Rdata::Txt(vec![Vec::new()]));
    }

    #[test]
    fn mdns_rdata_compressed_names_in_nsec_dname_and_kx_are_written_out() {
        let nsec = [&FIRST[..], &[0, 1, 0x40]].concat();
        let kx = [&[0, 10][..], &FIRST].concat();
        let bytes = response(&[A, (NSEC, &nsec), (DNAME, &FIRST), (KX, &kx)]);
        let message = Message::decode_mdns(&bytes).unwrap();
        let data: Vec<&[u8]> = message.answers[1..]
            .iter()
            .map(|r| opaque(&r.rdata))
            .collect();
        assert_eq!(data[0], [HOST_LOCAL, &[0, 1, 0x40]].concat());
        assert_eq!(data[1], HOST_LOCAL);
        assert_eq!(data[2], [&[0, 10][..], HOST_LOCAL].concat());
        assert_eq!(message.answers[1].rtype(), Type(NSEC));
        // What was read can be sent on: no pointer is left that means nothing outside the received message.
        let again = message.encode(&EncodeOptions::default()).unwrap();
        assert_eq!(Message::decode(&again.bytes).unwrap(), message);
    }

    #[test]
    fn mdns_rdata_a_name_that_cannot_be_expanded_stays_opaque_and_keeps_the_message() {
        // A pointer forward, a pointer cut short, a DNAME with an octet after its name, a KX too short for a name.
        let bad: [(u16, &[u8]); 4] = [
            (NSEC, &[0xC3, 0xFF, 0, 1, 0x40]),
            (NSEC, &[0xC0]),
            (DNAME, &[0xC0, 12, 0]),
            (KX, &[0]),
        ];
        let bytes = response(&[A, bad[0], bad[1], bad[2], bad[3]]);
        let message = Message::decode_mdns(&bytes).unwrap();
        for (record, (rtype, rdata)) in message.answers[1..].iter().zip(bad) {
            assert_eq!(record.rtype(), Type(rtype));
            assert_eq!(opaque(&record.rdata), rdata);
        }
        assert_eq!(message, Message::decode(&bytes).unwrap());
    }

    #[test]
    fn mdns_rdata_ordinary_decoding_is_unchanged_by_the_feature() {
        assert_eq!(
            Message::decode(&response(&[A, (16, &[])])),
            Err(Error::EmptyTxt)
        );
        let message = Message::decode(&response(&[A, (DNAME, &FIRST)])).unwrap();
        assert_eq!(opaque(&message.answers[1].rdata), FIRST);
    }

    #[test]
    fn mdns_rdata_other_errors_are_still_errors() {
        // A TXT string running past its RDATA, and a PTR whose name points forward.
        for record in [(16, &[5, b'a'][..]), (12, &[0xC3, 0xFF][..])] {
            let bytes = response(&[A, record]);
            let strict = Message::decode(&bytes);
            assert!(strict.is_err());
            assert_eq!(Message::decode_mdns(&bytes), strict);
        }
        let name = Name::from_dotted("host.local").unwrap();
        let message = Message::decode_mdns(&response(&[A])).unwrap();
        assert_eq!(message.answers[0].name, name);
    }
}
