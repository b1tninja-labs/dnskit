//! Reducing the TTLs of a DNS message by the time an HTTP cache held it (RFC 8484 5.1).
//!
//! The octets are changed in place, so that nothing else about the message does.

const SOA: u16 = 6;
const OPT: u16 = 41;

/// The offset after the name at `at`. A compression pointer ends a name, so nothing is followed.
fn after_name(message: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let length = usize::from(*message.get(at)?);
        match length & 0xc0 {
            0 if length == 0 => return Some(at + 1),
            0 => at += length + 1,
            0xc0 => return Some(at + 2),
            _ => return None,
        }
    }
}

fn u16_at(message: &[u8], at: usize) -> Option<u16> {
    let octets = message.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(octets.try_into().ok()?))
}

fn u32_at(message: &[u8], at: usize) -> Option<u32> {
    let octets = message.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(octets.try_into().ok()?))
}

/// Take `age` seconds from the TTL of every record, to no less than zero. An SOA in the authority section bounds how
/// long a negative answer lasts by the smaller of its TTL and its MINIMUM (RFC 2308 5), so its TTL is first lowered
/// to that. A TTL with the top bit set is read as the large number it is, as the client codec reads it before capping it
/// (RFC 8767 4). The OPT record's TTL holds flags and is left alone. `None` when the records cannot be walked.
pub(crate) fn reduce_ttls(message: &mut [u8], age: u32) -> Option<()> {
    let questions = u16_at(message, 4)?;
    let answers = usize::from(u16_at(message, 6)?);
    let authorities = usize::from(u16_at(message, 8)?);
    let additionals = usize::from(u16_at(message, 10)?);
    let mut at = 12;
    for _ in 0..questions {
        at = after_name(message, at)? + 4;
    }
    for record in 0..answers + authorities + additionals {
        at = after_name(message, at)?;
        let rtype = u16_at(message, at)?;
        let mut ttl = u32_at(message, at + 4)?;
        let data = at + 10;
        let next = data + usize::from(u16_at(message, at + 8)?);
        if next > message.len() {
            return None;
        }
        if rtype != OPT {
            if rtype == SOA && (answers..answers + authorities).contains(&record) {
                let minimum = next.checked_sub(4).filter(|&m| m >= data)?;
                ttl = ttl.min(u32_at(message, minimum)?);
            }
            message
                .get_mut(at + 4..at + 8)?
                .copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
        }
        at = next;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::{OPT, SOA, reduce_ttls};

    /// IANA `dns-parameters-4`.
    #[test]
    fn iana_type_numbers_written_here_are_pinned() {
        assert_eq!((SOA, OPT), (6, 41));
    }

    /// One question, one answer with a compressed owner, and an OPT.
    fn message() -> Vec<u8> {
        let mut m = vec![0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 1];
        m.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        m.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        m.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0]);
        m
    }

    #[test]
    fn only_the_record_ttls_change() {
        let mut aged = message();
        reduce_ttls(&mut aged, 25).unwrap();
        let mut expected = message();
        expected[28] = 35;
        assert_eq!(aged, expected);
    }

    #[test]
    fn a_ttl_with_the_top_bit_set_is_aged_as_the_large_number_it_is() {
        // RFC 8767 4, as the client codec reads it: large, then capped, not the zero of RFC 2181 8.
        for (sent, aged) in [(0x8000_0000_u32, 0x7fff_ffff_u32), (u32::MAX, u32::MAX - 1)] {
            let mut m = message();
            m[25..29].copy_from_slice(&sent.to_be_bytes());
            reduce_ttls(&mut m, 1).unwrap();
            assert_eq!(m[25..29], aged.to_be_bytes(), "{sent:#x}");
        }
    }

    #[test]
    fn a_message_cut_short_is_refused() {
        let whole = message();
        for length in 0..whole.len() {
            let mut cut = whole[..length].to_vec();
            assert_eq!(reduce_ttls(&mut cut, 1), None, "{length}");
        }
    }
}
