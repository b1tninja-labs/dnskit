//! `DotClient` against a TLS server on the loopback address. The key and certificate in `tests/data` were made for
//! this test and protect nothing.

use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use dnskit::client::stub::{Failure, Policy};
use dnskit::stream::{self, Reassembler};
use dnskit::wire::{Class, EncodeOptions, Message, Name, Rdata, Record, Ttl, Type};
use dnskit_tls::{DotClient, Error, ExchangeError, Pin, Refusal};
use tlskit::record::{ContentType, Tls13Sender, Tls13Suite};
use tlskit::signer::EcdsaSigner;
use tlskit::tls13::CipherSuite;
use tlskit::tls13_server::{Server, ServerConfig};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random;
use tlskit_io::tcp::TcpDriver;
use tlskit_pki::{key, pem};

const CERTIFICATE: &str = include_str!("data/server.pem");
const KEY: &str = include_str!("data/server.key");
/// A key that is not the certificate's.
const OTHER_KEY: &str = include_str!("data/other.key");

/// How long a test waits for what has to happen. A busy machine takes seconds over a handshake, so no budget here is a
/// measure of speed: the tests that time the client give it their own.
const PATIENT: Duration = Duration::from_secs(60);

fn certificate() -> Vec<u8> {
    pem::parse_one(CERTIFICATE).unwrap().data.clone()
}

/// Serve `connections` connections one after another, answering at most `per` queries on each before closing it.
/// The queries received are reported on the channel, which closes once the last connection is done with.
fn serve(
    key: &'static str,
    connections: usize,
    per: usize,
) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, queries) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming().take(connections) {
            let key::PrivateKey::P256(key) = key::from_pem(key).unwrap() else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate()],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let mut driver =
                TcpDriver::new(server, stream.unwrap(), MonotonicClock::new()).unwrap();
            if driver.handshake(PATIENT).is_err() {
                continue;
            }
            let mut messages = Reassembler::default();
            let mut answered = 0;
            while answered < per {
                let Ok(Some(data)) = driver.recv(PATIENT) else {
                    break;
                };
                let mut input = data.as_slice();
                while let Some(message) = messages.next_message(&mut input).unwrap() {
                    let answer = stream::frame(&reply(&message)).unwrap();
                    // Reported before the answer is written: a client that hung up must not hide what it sent.
                    sender.send(message).unwrap();
                    driver.send(&answer).unwrap();
                    answered += 1;
                }
            }
            let _ = driver.close();
        }
    });
    (address, queries)
}

/// The one connection of [`serve`] ended without a query. This waits for the server to be done with it, not for a
/// length of time in which a slow server might not have read the query yet.
fn assert_nothing_sent(queries: &mpsc::Receiver<Vec<u8>>) {
    let got = queries.recv_timeout(PATIENT);
    assert_eq!(got, Err(RecvTimeoutError::Disconnected));
}

fn reply(query: &[u8]) -> Vec<u8> {
    let mut message = Message::decode(query).unwrap();
    message.header.qr = true;
    message.header.ra = true;
    message.additional.clear();
    let question = message.questions[0].clone();
    message.answers = vec![Record {
        name: question.name,
        class: Class::IN,
        ttl: Ttl::from_wire(60),
        rdata: Rdata::A([192, 0, 2, 1].into()),
    }];
    message.encode(&EncodeOptions::default()).unwrap().bytes
}

fn client(server: SocketAddr, pin: Pin) -> DotClient {
    let policy = Policy {
        attempts: 1,
        timeout: PATIENT,
        max_timeout: PATIENT,
        deadline: PATIENT,
        ..Policy::default()
    };
    DotClient::new(server, Some("dnskit.test".into()), vec![pin], policy).unwrap()
}

fn name(text: &str) -> Name {
    Name::from_presentation(text).unwrap()
}

#[test]
fn dot_asks_twice_on_one_connection_with_padded_queries() {
    let (server, queries) = serve(KEY, 1, 2);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    for host in ["one.example.test", "two.example.test"] {
        let answer = client.resolve(name(host), Type::A).unwrap().unwrap();
        assert_eq!(answer.records[0].rdata, Rdata::A([192, 0, 2, 1].into()));
        assert_eq!(queries.recv_timeout(PATIENT).unwrap().len(), 128);
    }
    assert_eq!(client.connections(), 1);
}

#[test]
fn dot_opens_again_after_the_server_closes() {
    let (server, _queries) = serve(KEY, 2, 1);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    for host in ["one.example.test", "two.example.test"] {
        assert!(
            client.resolve(name(host), Type::A).unwrap().is_ok(),
            "{host}"
        );
    }
    assert_eq!(client.connections(), 2);
}

#[test]
fn dot_sends_nothing_to_a_server_with_another_key() {
    let (server, queries) = serve(KEY, 1, 1);
    let wrong = Pin::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let mut client = client(server, wrong);
    let refused = client.resolve(name("one.example.test"), Type::A);
    assert_nothing_sent(&queries);
    let real = Pin::of_certificate(&certificate()).unwrap();
    assert!(
        matches!(&refused, Err(Error::Refused(Refusal::PinMismatch(p))) if *p == real),
        "{refused:?}"
    );
    assert_eq!(client.connections(), 0);
}

#[test]
fn dot_refuses_the_pinned_certificate_without_its_key() {
    let (server, queries) = serve(OTHER_KEY, 1, 1);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    let refused = client.resolve(name("one.example.test"), Type::A);
    assert_nothing_sent(&queries);
    assert!(
        matches!(refused, Err(Error::Refused(Refusal::Signature))),
        "{refused:?}"
    );
}

#[test]
fn dot_reports_a_server_that_is_not_there() {
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut client = client(closed, Pin::of_certificate(&certificate()).unwrap());
    let end = client.resolve(name("one.example.test"), Type::A).unwrap();
    assert_eq!(end, Err(Failure::NoAnswer { rcode: None }));
    assert!(client.last_error().is_some());
}

#[test]
fn pin_parse_refuses_base64_that_is_not_canonical() {
    // 43 characters carry 258 bits for 256: the last one's low two bits must be clear, or no digest has this text and
    // the pin could only fail at connect time.
    let body = "A".repeat(42);
    for last in ["B", "C", "D", "/"] {
        let text = format!("{body}{last}=");
        assert!(Pin::parse(&text).is_err(), "{text}");
    }
    for last in ["A", "E", "w", "8"] {
        let text = format!("{body}{last}=");
        assert!(Pin::parse(&text).is_ok(), "{text}");
    }
}

#[test]
fn pin_parse_judges_a_final_letter_or_digit_by_its_value() {
    // The last of the 43 characters has to be a multiple of four in the base64 alphabet, whichever kind it is.
    let canonical = "AEIMQUYcgkosw048";
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for body in ["A".repeat(42), "Zz9+/".repeat(8) + "xy"] {
        assert_eq!(body.len(), 42);
        for last in alphabet.chars() {
            let text = format!("{body}{last}=");
            assert_eq!(
                Pin::parse(&text).is_ok(),
                canonical.contains(last),
                "{text}"
            );
        }
    }
    for last in ["B", "d", "1"] {
        let text = format!("{}{last}=", "A".repeat(42));
        assert!(Pin::parse(&text).is_err(), "{text}");
    }
}

#[test]
fn dot_pin_text_and_configuration() {
    let pin = Pin::of_certificate(&certificate()).unwrap();
    // The value `openssl pkey -pubout | openssl dgst -sha256 -binary | openssl base64` gives for server.key.
    assert_eq!(
        pin.to_string(),
        "OkCoZLDeKGGlGxCMfmhTZJnb+K91RmUVTiwkDfRJc3E="
    );
    assert_eq!(Pin::parse(&pin.to_string()).unwrap(), pin);
    for bad in ["", "abc=", "OkCoZLDeKGGlGxCMfmhTZJnb+K91RmUVTiwkDfRJc3E"] {
        assert!(Pin::parse(bad).is_err(), "{bad}");
    }
    let server = "127.0.0.1:853".parse().unwrap();
    assert!(matches!(
        DotClient::new(server, None, Vec::new(), Policy::default()),
        Err(Error::Config(_))
    ));
}

/// A TLS 1.2 record holding `payload`, a handshake fragment.
fn handshake_record(payload: &[u8]) -> Vec<u8> {
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    record.extend_from_slice(payload);
    record
}

#[test]
fn dot_gives_up_on_time_when_an_unauthenticated_server_floods() {
    // A TLS 1.2 ServerHello, which nothing authenticates, and then HelloRequests without end. The client refuses the
    // first and passes over the rest, so every read succeeds and only its own look at the clock ends the handshake.
    let mut hello = vec![3, 3];
    hello.extend_from_slice(&[0x11; 32]);
    hello.extend_from_slice(&[0, 0xc0, 0x2b, 0, 0, 9, 0, 0x17, 0, 0, 0xff, 1, 0, 1, 0]);
    let mut server_hello = vec![2, 0, 0, u8::try_from(hello.len()).unwrap()];
    server_hello.extend_from_slice(&hello);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (done, finished) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        stream.write_all(&handshake_record(&server_hello)).unwrap();
        let flood = handshake_record(&[0; 16384]);
        let mut sent = 0;
        // Held open whatever happens to the writes: closing it would free a blocked client.
        while finished.try_recv() == Err(mpsc::TryRecvError::Empty) {
            match stream.write(&flood[sent..]) {
                Ok(n) => sent = (sent + n) % flood.len(),
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    let policy = Policy {
        attempts: 1,
        timeout: Duration::from_secs(1),
        deadline: Duration::from_secs(2),
        ..Policy::default()
    };
    let (ended, end) = mpsc::channel();
    let client_thread = thread::spawn(move || {
        let pin = Pin::of_certificate(&certificate()).unwrap();
        let mut client = DotClient::new(address, None, vec![pin], policy).unwrap();
        let started = Instant::now();
        let got = client.resolve(name("one.example.test"), Type::A).unwrap();
        ended.send((got, started.elapsed())).unwrap();
    });
    // A client that never looks at the clock reads this flood for as long as it lasts.
    let (got, took) = end.recv_timeout(PATIENT).expect("the client gives up");
    done.send(()).unwrap();
    server.join().unwrap();
    client_thread.join().unwrap();
    assert!(got.is_err(), "{got:?}");
    assert!(took < Duration::from_secs(10), "took {took:?}");
}

#[test]
fn dot_gives_up_on_time_when_the_pinned_server_asks_for_key_updates_and_reads_none() {
    // After the query, KeyUpdates that each ask for one back, and nothing is read: the client's answers fill the
    // socket until a write of its own blocks. The records are made here, since the server engine asks for one KeyUpdate
    // at a time.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (done, finished) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let key::PrivateKey::P256(key) = key::from_pem(KEY).unwrap() else {
            panic!("a P-256 key");
        };
        let config = ServerConfig {
            certificate_chain: vec![certificate()],
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            ..ServerConfig::default()
        };
        let inputs = random::server_inputs(&config.groups).unwrap();
        let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
        let mut driver =
            TcpDriver::new(server, stream.try_clone().unwrap(), MonotonicClock::new()).unwrap();
        driver.handshake(PATIENT).unwrap();
        driver.recv(PATIENT).unwrap().expect("the query");
        let secrets = driver.engine().handshake().secrets();
        let mut sender = Tls13Sender::new();
        sender
            .install(
                Tls13Suite::from_code(CipherSuite::AES_128_GCM_SHA256.0).unwrap(),
                secrets.server_application_traffic_secret().unwrap(),
            )
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut batch = Vec::new();
        let mut sent = 0;
        let mut taken = Instant::now();
        let mut longest_stall = Duration::ZERO;
        while finished.try_recv() == Err(mpsc::TryRecvError::Empty) {
            if sent == batch.len() {
                batch.clear();
                sent = 0;
                for _ in 0..256 {
                    // A KeyUpdate with `update_requested`; what follows it is under the next key.
                    sender
                        .write(ContentType::Handshake, &[24, 0, 0, 1, 1], &mut batch)
                        .unwrap();
                    sender.key_update().unwrap();
                }
            }
            match stream.write(&batch[sent..]) {
                Ok(n) => {
                    sent += n;
                    taken = Instant::now();
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
            longest_stall = longest_stall.max(taken.elapsed());
        }
        longest_stall
    });
    let budget = Duration::from_secs(20);
    let (ended, end) = mpsc::channel();
    let client_thread = thread::spawn(move || {
        let mut client = client(address, Pin::of_certificate(&certificate()).unwrap());
        let got = client.exchange(&query_for(1), budget);
        ended
            .send((got.is_err(), client.last_error().map(str::to_owned)))
            .unwrap();
    });
    // A write with no time limit never returns.
    let (failed, error) = end.recv_timeout(PATIENT).expect("the client gives up");
    done.send(()).unwrap();
    let stalled = server.join().unwrap();
    client_thread.join().unwrap();
    assert!(failed);
    assert_eq!(error.as_deref(), Some("Timeout"));
    // The client took nothing for this long while the connection was open: it was not reading because it was writing.
    assert!(stalled > Duration::from_secs(1), "stalled {stalled:?}");
}

#[test]
fn dot_takes_an_answer_followed_by_broken_framing_at_once() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let key::PrivateKey::P256(key) = key::from_pem(KEY).unwrap() else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate()],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let mut driver =
                TcpDriver::new(server, stream.unwrap(), MonotonicClock::new()).unwrap();
            if driver.handshake(PATIENT).is_err() {
                continue;
            }
            let mut messages = Reassembler::default();
            let mut answered = 0;
            while let Ok(Some(data)) = driver.recv(PATIENT) {
                let mut input = data.as_slice();
                while let Some(message) = messages.next_message(&mut input).unwrap() {
                    let mut out = stream::frame(&reply(&message)).unwrap();
                    answered += 1;
                    if answered == 2 {
                        // A zero length, in the same record as the answer.
                        out.extend_from_slice(&[0, 0]);
                    }
                    driver.send(&out).unwrap();
                }
            }
        }
    });
    let mut client = client(address, Pin::of_certificate(&certificate()).unwrap());
    client
        .resolve(name("one.example.test"), Type::A)
        .unwrap()
        .unwrap();
    let started = Instant::now();
    client
        .resolve(name("two.example.test"), Type::A)
        .unwrap()
        .unwrap();
    let took = started.elapsed();
    // A client that waited for more of the stream would take the whole of its budget.
    assert!(took < PATIENT / 2, "took {took:?}");
    assert_eq!(client.connections(), 1, "nothing was left to ask again");
    // The stream cannot be read any further, so the next lookup needs a new connection.
    client
        .resolve(name("three.example.test"), Type::A)
        .unwrap()
        .unwrap();
    assert_eq!(client.connections(), 2);
}

#[test]
fn dot_refuses_a_server_name_tls_cannot_send() {
    let pin = Pin::of_certificate(&certificate()).unwrap();
    let server = "127.0.0.1:853".parse().unwrap();
    for bad in ["", "dns.example.test.", "dns example"] {
        let made = DotClient::new(
            server,
            Some(bad.into()),
            vec![pin.clone()],
            Policy::default(),
        );
        assert!(matches!(made, Err(Error::Config(_))), "{bad:?}");
    }
}

#[test]
fn dot_takes_timeouts_too_long_for_the_clock() {
    let (server, _queries) = serve(KEY, 1, 1);
    let policy = Policy {
        timeout: Duration::MAX,
        max_timeout: Duration::MAX,
        deadline: Duration::MAX,
        ..Policy::default()
    };
    let pin = Pin::of_certificate(&certificate()).unwrap();
    let mut client = DotClient::new(server, None, vec![pin], policy).unwrap();
    assert!(
        client
            .resolve(name("one.example.test"), Type::A)
            .unwrap()
            .is_ok()
    );
}

/// One connection that answers each query with the writes `script` makes of it, in TLS records of their own.
fn serve_writes(script: fn(&[u8]) -> Vec<Vec<u8>>) -> SocketAddr {
    serve_writes_on(script, 1)
}

/// [`serve_writes`] for `connections` connections one after another.
fn serve_writes_on(script: fn(&[u8]) -> Vec<Vec<u8>>, connections: usize) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming().take(connections) {
            let key::PrivateKey::P256(key) = key::from_pem(KEY).unwrap() else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate()],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let mut driver =
                TcpDriver::new(server, stream.unwrap(), MonotonicClock::new()).unwrap();
            if driver.handshake(PATIENT).is_err() {
                continue;
            }
            let mut messages = Reassembler::default();
            while let Ok(Some(data)) = driver.recv(PATIENT) {
                let mut input = data.as_slice();
                while let Some(message) = messages.next_message(&mut input).unwrap() {
                    for write in script(&message) {
                        thread::sleep(Duration::from_millis(50));
                        driver.send(&write).unwrap();
                    }
                }
            }
        }
    });
    address
}

/// A query as a caller that makes its own sends it: an ID it likes and no padding.
fn query_for(id: u16) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(b"\x03one\x07example\x04test\x00\x00\x01\x00\x01");
    bytes
}

#[test]
fn dot_exchange_sends_the_query_as_it_is_and_reuses_the_connection() {
    let (server, queries) = serve(KEY, 1, 2);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    for id in [0xBEEF, 0x1234] {
        let query = query_for(id);
        let reply = client.exchange(&query, PATIENT).unwrap();
        assert_eq!(queries.recv_timeout(PATIENT).unwrap(), query);
        assert_eq!(reply.age, 0);
        assert_eq!(reply.message, self::reply(&query));
    }
    assert_eq!(client.connections(), 1);
}

#[test]
fn dot_exchange_opens_again_after_the_server_closes() {
    let (server, _queries) = serve(KEY, 2, 1);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    for id in [1, 2] {
        assert!(client.exchange(&query_for(id), PATIENT).is_ok(), "{id}");
    }
    assert_eq!(client.connections(), 2);
}

#[test]
fn dot_exchange_passes_over_a_message_with_another_id() {
    let server = serve_writes(|query| {
        let mut other = reply(query);
        other[..2].copy_from_slice(&[0, 9]);
        *other.last_mut().unwrap() ^= 0xff;
        // Two messages in one write, the stranger first.
        vec![
            [
                stream::frame(&other).unwrap(),
                stream::frame(&reply(query)).unwrap(),
            ]
            .concat(),
        ]
    });
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    let reply = client.exchange(&query_for(0x0102), PATIENT).unwrap();
    assert_eq!(reply.message, self::reply(&query_for(0x0102)));
}

#[test]
fn dot_exchange_reads_a_reply_that_comes_in_pieces() {
    let server = serve_writes(|query| {
        let framed = stream::frame(&reply(query)).unwrap();
        let (head, tail) = framed.split_at(framed.len() / 2);
        vec![head[..1].to_vec(), head[1..].to_vec(), tail.to_vec()]
    });
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    let reply = client.exchange(&query_for(0x0102), PATIENT).unwrap();
    assert_eq!(reply.message, self::reply(&query_for(0x0102)));
}

#[test]
fn dot_exchange_sends_nothing_to_a_server_with_another_key() {
    let (server, queries) = serve(KEY, 1, 1);
    let wrong = Pin::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let mut client = client(server, wrong);
    let refused = client.exchange(&query_for(1), PATIENT);
    assert_nothing_sent(&queries);
    let real = Pin::of_certificate(&certificate()).unwrap();
    assert!(
        matches!(&refused, Err(ExchangeError::Refused(Refusal::PinMismatch(p))) if *p == real),
        "{refused:?}"
    );
}

#[test]
fn dot_exchange_gives_up_when_the_time_is_up() {
    let server = serve_writes(|_| Vec::new());
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    let started = Instant::now();
    let got = client.exchange(&query_for(1), Duration::from_millis(600));
    let took = started.elapsed();
    assert!(matches!(got, Err(ExchangeError::Failed(_))), "{got:?}");
    assert!(took >= Duration::from_millis(500), "took {took:?}");
    assert!(took < Duration::from_secs(3), "took {took:?}");
    assert_eq!(client.last_error(), Some("Timeout"));
    assert!(matches!(
        client.exchange(&[1], PATIENT),
        Err(ExchangeError::Failed(_))
    ));
}

#[test]
fn dot_exchange_drops_a_connection_that_holds_part_of_a_frame() {
    // The reply, and the first octets of a frame that never finishes, in one write.
    let server = serve_writes_on(
        |query| vec![[stream::frame(&reply(query)).unwrap(), vec![0, 64, 0xAA]].concat()],
        2,
    );
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    for id in [1, 2] {
        let query = query_for(id);
        let got = client.exchange(&query, PATIENT).unwrap();
        assert_eq!(got.message, reply(&query), "{id}");
    }
    assert_eq!(client.connections(), 2);
}

/// A query for `one.example.test` as `query_for` makes it, answered by `script`'s one write.
fn exchange_with(script: fn(&[u8]) -> Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
    let server = serve_writes(script);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    client
        .exchange(&query_for(0x0102), PATIENT)
        .map(|r| r.message)
        .map_err(|e| e.to_string())
}

/// `wrong` and then the reply to `query`, in one write: a client that has the reply has read `wrong` first.
fn before_the_reply(wrong: &[u8], query: &[u8]) -> Vec<Vec<u8>> {
    vec![
        [
            stream::frame(wrong).unwrap(),
            stream::frame(&reply(query)).unwrap(),
        ]
        .concat(),
    ]
}

/// The client reads the message `script` puts before the reply and takes the reply instead. A test that only waited
/// for the client to give up would pass when the message never arrived.
fn assert_passed_over(script: fn(&[u8]) -> Vec<Vec<u8>>) {
    assert_eq!(exchange_with(script), Ok(reply(&query_for(0x0102))));
}

#[test]
fn dot_exchange_does_not_take_the_query_echoed_back() {
    assert_passed_over(|query| before_the_reply(query, query));
}

#[test]
fn dot_exchange_does_not_take_a_reply_to_another_question() {
    assert_passed_over(|query| {
        let mut other = reply(query);
        // `one` becomes `two`: the same ID, a response, and another name.
        other[13..16].copy_from_slice(b"two");
        before_the_reply(&other, query)
    });
    assert_passed_over(|query| {
        let mut other = reply(query);
        // The type A becomes AAAA.
        let at = 12 + 1 + 3 + 1 + 7 + 1 + 4 + 1;
        other[at + 1] = 28;
        before_the_reply(&other, query)
    });
}

#[test]
fn dot_exchange_takes_the_reply_after_a_wrong_one_and_folds_case() {
    let got = exchange_with(|query| {
        let mut mixed = reply(query);
        mixed[13..16].copy_from_slice(b"ONE");
        vec![
            [
                stream::frame(query).unwrap(),
                stream::frame(&mixed).unwrap(),
            ]
            .concat(),
        ]
    })
    .unwrap();
    assert_eq!(&got[13..16], b"ONE");
}

#[test]
fn dot_exchange_keeps_the_connection_when_the_query_is_too_long_to_frame() {
    let (server, _queries) = serve(KEY, 1, 2);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    assert!(client.exchange(&query_for(1), PATIENT).is_ok());
    let mut long = query_for(2);
    long.resize(70_000, 0);
    assert!(matches!(
        client.exchange(&long, PATIENT),
        Err(ExchangeError::Failed(_))
    ));
    assert!(client.exchange(&query_for(3), PATIENT).is_ok());
    assert_eq!(client.connections(), 1);
}

/// A header alone: the ID of `query_for(0x0102)`, a response or not, the given RCODE and no question.
fn bare(flags: u8, rcode: u8) -> Vec<u8> {
    vec![1, 2, flags, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0]
}

#[test]
fn dot_exchange_takes_an_error_that_has_no_question() {
    // FORMERR, SERVFAIL, NXDOMAIN, NOTIMP and REFUSED (RFC 7858 3.3 matches a question only when there is one).
    for rcode in [1, 2, 3, 4, 5] {
        let server = serve_writes(|query| {
            // The RCODE asked for is carried in the ID the query was given.
            let mut answer = bare(0x81, query[1]);
            answer[..2].copy_from_slice(&query[..2]);
            vec![stream::frame(&answer).unwrap()]
        });
        let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
        let got = client.exchange(&query_for(rcode), PATIENT).unwrap();
        assert_eq!(u16::from(got.message[3] & 0x0f), rcode, "{rcode}");
        assert_eq!(got.message[..2], rcode.to_be_bytes());
    }
}

#[test]
fn dot_exchange_does_not_take_a_reply_without_a_question_that_is_no_error() {
    for script in [
        // NOERROR says something about a question, so it has to repeat it.
        (|query| before_the_reply(&bare(0x81, 0), query)) as fn(&[u8]) -> Vec<Vec<u8>>,
        // An error with QR clear is not a response.
        |query| before_the_reply(&bare(0x01, 5), query),
        // An error for another ID is not ours.
        |query| {
            let mut other = bare(0x81, 5);
            other[0] = 9;
            before_the_reply(&other, query)
        },
    ] {
        assert_passed_over(script);
    }
}

#[test]
fn dot_exchange_sends_no_query_shorter_than_a_header() {
    let server = serve_writes(|_| vec![stream::frame(&bare(0x81, 0)).unwrap()]);
    let mut client = client(server, Pin::of_certificate(&certificate()).unwrap());
    let header = [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for length in [0, 1, 2, 11] {
        let got = client.exchange(&header[..length], PATIENT);
        assert!(
            matches!(&got, Err(ExchangeError::Failed(why)) if why.contains("shorter")),
            "{length}: {got:?}"
        );
    }
    assert_eq!(client.connections(), 0);
    // Twelve octets are a header, and go.
    assert!(client.exchange(&header, PATIENT).is_ok());
}

#[test]
fn dot_exchange_sends_no_query_down_a_stream_with_broken_framing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, seen) = mpsc::channel();
    thread::spawn(move || {
        for (number, stream) in listener.incoming().take(2).enumerate() {
            let sender = sender.clone();
            thread::spawn(move || {
                let key::PrivateKey::P256(key) = key::from_pem(KEY).unwrap() else {
                    panic!("a P-256 key");
                };
                let config = ServerConfig {
                    certificate_chain: vec![certificate()],
                    ..ServerConfig::default()
                };
                let inputs = random::server_inputs(&config.groups).unwrap();
                let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
                let mut driver =
                    TcpDriver::new(server, stream.unwrap(), MonotonicClock::new()).unwrap();
                if driver.handshake(PATIENT).is_err() {
                    return;
                }
                let mut messages = Reassembler::default();
                while let Ok(Some(data)) = driver.recv(PATIENT) {
                    let mut input = data.as_slice();
                    while let Some(message) = messages.next_message(&mut input).unwrap() {
                        sender.send(number).unwrap();
                        let mut out = stream::frame(&reply(&message)).unwrap();
                        if number == 0 {
                            out.extend_from_slice(&[0, 0]);
                        }
                        let _ = driver.send(&out);
                    }
                }
            });
        }
    });
    let mut client = client(address, Pin::of_certificate(&certificate()).unwrap());
    client.exchange(&query_for(1), PATIENT).unwrap();
    client.exchange(&query_for(2), PATIENT).unwrap();
    thread::sleep(Duration::from_millis(300));
    assert_eq!(seen.try_iter().collect::<Vec<_>>(), [0, 1]);
}
