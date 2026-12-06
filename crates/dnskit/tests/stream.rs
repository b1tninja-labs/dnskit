//! Rows `dns.stream.frame`, `dns.stream.reassemble` and `hostile.stream` (ROADMAP.md).

use dnskit::stream::{Reassembler, StreamError, frame, frame_with_max};

/// A message of `len` octets whose first octet is `tag`, the rest a counting pattern.
fn msg(len: usize, tag: u8) -> Vec<u8> {
    let mut m = vec![tag];
    m.extend((1..len).map(|i| u8::try_from(i % 251).unwrap()));
    m.truncate(len);
    m
}

/// Feeds `chunk` and collects every message it completes.
fn drain(r: &mut Reassembler, chunk: &[u8]) -> Result<Vec<Vec<u8>>, StreamError> {
    let mut input = chunk;
    let mut out = Vec::new();
    while let Some(m) = r.next_message(&mut input)? {
        out.push(m);
    }
    assert!(input.is_empty(), "input must be fully consumed");
    Ok(out)
}

// ---- dns.stream.frame ----

#[test]
fn dns_stream_frame_prefix_is_big_endian_and_contiguous() {
    let m = msg(300, 7);
    let f = frame(&m).unwrap();
    assert_eq!(f.len(), 302);
    assert_eq!(f[..2], [0x01, 0x2c]); // 300, not byte-swapped
    assert_eq!(f[2..], m[..]);
}

#[test]
fn dns_stream_frame_rejects_zero_short_and_long() {
    assert_eq!(frame(&[]), Err(StreamError::ZeroLength));
    assert_eq!(frame(&[0; 11]), Err(StreamError::TooShort { len: 11 }));
    assert!(frame(&[0; 12]).is_ok());
    assert!(frame(&vec![0; 65_535]).is_ok());
    assert_eq!(
        frame(&vec![0; 65_536]),
        Err(StreamError::TooLong {
            len: 65_536,
            max: 65_535
        })
    );
}

#[test]
fn dns_stream_frame_honours_a_configured_maximum() {
    assert!(frame_with_max(&[0; 512], 512).is_ok());
    assert_eq!(
        frame_with_max(&[0; 513], 512),
        Err(StreamError::TooLong { len: 513, max: 512 })
    );
}

// ---- dns.stream.reassemble ----

#[test]
fn dns_stream_reassemble_one_octet_at_a_time() {
    let m = msg(40, 1);
    let f = frame(&m).unwrap();
    let mut r = Reassembler::new(512);
    let mut got = Vec::new();
    for b in &f {
        got.extend(drain(&mut r, std::slice::from_ref(b)).unwrap());
    }
    assert_eq!(got, vec![m]);
    assert!(r.is_idle());
    assert_eq!(r.completed(), 1);
}

#[test]
fn dns_stream_reassemble_length_split_across_feeds() {
    let m = msg(300, 2);
    let f = frame(&m).unwrap();
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &f[..1]).unwrap(), Vec::<Vec<u8>>::new());
    assert!(!r.is_idle());
    assert_eq!(r.buffered_len(), 1);
    assert_eq!(drain(&mut r, &f[1..]).unwrap(), vec![m]);
}

#[test]
fn dns_stream_reassemble_two_messages_in_one_feed() {
    let (a, b) = (msg(12, 3), msg(100, 4));
    let mut f = frame(&a).unwrap();
    f.extend(frame(&b).unwrap());
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &f).unwrap(), vec![a, b]);
    assert!(r.is_idle());
}

#[test]
fn dns_stream_reassemble_message_straddling_a_feed_boundary() {
    let (a, b) = (msg(50, 5), msg(60, 6));
    let mut f = frame(&a).unwrap();
    f.extend(frame(&b).unwrap());
    let mut r = Reassembler::new(512);
    // Cut in the middle of the second message's body.
    let cut = 52 + 2 + 10;
    assert_eq!(drain(&mut r, &f[..cut]).unwrap(), vec![a]);
    assert_eq!(r.octets_needed(), 50);
    assert_eq!(drain(&mut r, &f[cut..]).unwrap(), vec![b]);
}

#[test]
fn dns_stream_reassemble_every_split_point_agrees() {
    let (a, b) = (msg(20, 8), msg(33, 9));
    let mut f = frame(&a).unwrap();
    f.extend(frame(&b).unwrap());
    for cut in 0..=f.len() {
        let mut r = Reassembler::new(512);
        let mut got = drain(&mut r, &f[..cut]).unwrap();
        got.extend(drain(&mut r, &f[cut..]).unwrap());
        assert_eq!(got, vec![a.clone(), b.clone()], "cut {cut}");
    }
}

// ---- hostile.stream ----

#[test]
fn hostile_stream_zero_length() {
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &[0, 0]), Err(StreamError::ZeroLength));
}

#[test]
fn hostile_stream_short_lengths() {
    for len in 1u8..12 {
        let mut r = Reassembler::new(512);
        assert_eq!(
            drain(&mut r, &[0, len]),
            Err(StreamError::TooShort {
                len: usize::from(len)
            })
        );
    }
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &[0, 12]).unwrap(), Vec::<Vec<u8>>::new());
}

#[test]
fn hostile_stream_oversize_length_refused_before_buffering() {
    let mut r = Reassembler::new(512);
    // Prefix says 513; the body that follows must never be taken in.
    let mut input: &[u8] = &[0x02, 0x01, 1, 2, 3, 4];
    assert_eq!(
        r.next_message(&mut input),
        Err(StreamError::TooLong { len: 513, max: 512 })
    );
    assert_eq!(input, &[1, 2, 3, 4], "body octets are left untouched");
    assert_eq!(r.buffered_len(), 0);
    // The error is sticky: framing is lost.
    let mut more: &[u8] = &[0, 12];
    assert!(r.next_message(&mut more).is_err());
    assert!(r.failure().is_some());
}

#[test]
fn hostile_stream_exact_cap_is_accepted() {
    let m = msg(512, 1);
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &frame(&m).unwrap()).unwrap(), vec![m]);
}

#[test]
fn hostile_stream_slowloris_is_bounded() {
    let cap = 600;
    let m = msg(cap, 1);
    let f = frame(&m).unwrap();
    let mut r = Reassembler::new(cap);
    for b in &f[..f.len() - 1] {
        assert_eq!(
            drain(&mut r, std::slice::from_ref(b)).unwrap(),
            Vec::<Vec<u8>>::new()
        );
        assert!(r.buffered_len() <= cap + 2);
        assert_eq!(r.completed(), 0, "no full message, so no timer reset");
    }
    assert_eq!(r.octets_needed(), 1);
    let last = f.last().unwrap();
    assert_eq!(drain(&mut r, std::slice::from_ref(last)).unwrap(), vec![m]);
    assert_eq!(r.completed(), 1);
}

#[test]
fn hostile_stream_many_back_to_back_minimum_messages() {
    let m = msg(12, 0xaa);
    let one = frame(&m).unwrap();
    let mut f = Vec::new();
    for _ in 0..5000 {
        f.extend_from_slice(&one);
    }
    let mut r = Reassembler::new(512);
    let got = drain(&mut r, &f).unwrap();
    assert_eq!(got.len(), 5000);
    assert!(got.iter().all(|g| *g == m));
    assert_eq!(r.completed(), 5000);
    assert!(r.is_idle());
}

#[test]
fn hostile_stream_half_message_then_stop() {
    let m = msg(200, 1);
    let f = frame(&m).unwrap();
    let mut r = Reassembler::new(512);
    assert_eq!(drain(&mut r, &f[..100]).unwrap(), Vec::<Vec<u8>>::new());
    // Idle state is data: partial bytes held, none completed, more needed.
    assert!(!r.is_idle());
    assert_eq!(r.buffered_len(), 100);
    assert_eq!(r.octets_needed(), 102);
    assert_eq!(r.completed(), 0);
    assert_eq!(r.failure(), None);
}

#[test]
fn hostile_stream_peer_cannot_grow_memory_past_one_message() {
    // Well-formed maximum-size messages, one octet short each time: the buffer stays bounded.
    let cap = 64;
    let mut r = Reassembler::new(cap);
    let one = frame(&msg(cap, 1)).unwrap();
    for _ in 0..100 {
        let mut input = &one[..one.len() - 1];
        while r.next_message(&mut input).unwrap().is_some() {}
        assert!(r.buffered_len() <= cap + 2);
        let mut tail = &one[one.len() - 1..];
        assert!(r.next_message(&mut tail).unwrap().is_some());
    }
}

#[test]
fn reassembler_clamps_its_maximum() {
    assert_eq!(Reassembler::new(0).max_message(), 12);
    assert_eq!(Reassembler::new(1 << 20).max_message(), 65_535);
    assert_eq!(Reassembler::default().max_message(), 65_535);
}

#[test]
fn frame_with_max_clamps_silently_by_design() {
    // `max` is not validated; it is clamped into 12..=65535 like `Reassembler::new` (documented on the function).
    assert_eq!(dnskit::stream::HEADER_LEN, dnskit::wire::HEADER_LEN);
    assert!(frame_with_max(&[0; 12], 0).is_ok());
    assert_eq!(
        frame_with_max(&[0; 13], 5),
        Err(StreamError::TooLong { len: 13, max: 12 })
    );
    assert!(frame_with_max(&vec![0; 65_535], usize::MAX).is_ok());
    assert_eq!(
        frame_with_max(&vec![0; 65_536], usize::MAX),
        Err(StreamError::TooLong {
            len: 65_536,
            max: 65_535
        })
    );
}
