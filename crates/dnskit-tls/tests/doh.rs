//! `DohClient` against a TLS server on the loopback address that answers with whatever HTTP a test gives it. The key
//! and certificate in `tests/data` were made for these tests and protect nothing.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use dnskit::client::stub::{Answer, Failure, Policy};
use dnskit::wire::{Class, EncodeOptions, Message, Name, Rcode, Rdata, Record, Soa, Ttl, Type};
use dnskit_tls::{DOH_PATH, DohClient, Error, ExchangeError, Pin, Refusal};
use tlskit::signer::EcdsaSigner;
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

fn pin() -> Pin {
    Pin::of_certificate(&certificate()).unwrap()
}

/// What a server does after it has written its answer.
#[derive(Clone, Copy)]
enum Then {
    /// Read the next request.
    Keep,
    /// Send `close_notify` and close.
    Close,
    /// Close the socket with no `close_notify`.
    Drop,
}

/// What a server answers one request with.
struct Reply {
    /// Each is written by itself, so in TLS records of its own.
    writes: Vec<Vec<u8>>,
    /// The wait before each write.
    pause: Duration,
    then: Then,
}

impl Reply {
    fn keep(bytes: Vec<u8>) -> Self {
        Self::then(bytes, Then::Keep)
    }

    fn then(bytes: Vec<u8>, then: Then) -> Self {
        Self {
            writes: vec![bytes],
            pause: Duration::ZERO,
            then,
        }
    }
}

/// A request the server read.
struct Seen {
    head: String,
    body: Vec<u8>,
    offered: Vec<Vec<u8>>,
}

struct Setup {
    key: &'static str,
    alpn: Vec<Vec<u8>>,
    /// How many connections are served before the channel of requests closes.
    connections: usize,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            key: KEY,
            alpn: vec![b"http/1.1".to_vec()],
            connections: usize::MAX,
        }
    }
}

/// The head and content of the first request in `data`, once all of it is there.
fn request(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let end = data.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8(data[..end].to_vec()).unwrap();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .map_or(0, |n| n.parse().unwrap());
    Some((head, data.get(end..end + length)?.to_vec()))
}

/// Serve connections one after another. `script` is given the number of the request, counted over all connections,
/// and the query in it.
fn serve_with(
    setup: Setup,
    mut script: impl FnMut(usize, &[u8]) -> Reply + Send + 'static,
) -> (SocketAddr, mpsc::Receiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, seen) = mpsc::channel();
    thread::spawn(move || {
        let mut number = 0;
        for stream in listener.incoming().take(setup.connections) {
            let key::PrivateKey::P256(key) = key::from_pem(setup.key).unwrap() else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate()],
                alpn: setup.alpn.clone(),
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let mut driver =
                TcpDriver::new(server, stream.unwrap(), MonotonicClock::new()).unwrap();
            if driver.handshake(PATIENT).is_err() {
                continue;
            }
            let offered = driver.engine().handshake().client_alpn().to_vec();
            let mut data = Vec::new();
            'connection: loop {
                let Some((head, body)) = request(&data) else {
                    match driver.recv(PATIENT) {
                        Ok(Some(more)) => data.extend_from_slice(&more),
                        _ => break,
                    }
                    continue;
                };
                data.clear();
                let reply = script(number, &body);
                number += 1;
                let offered = offered.clone();
                let _ = sender.send(Seen {
                    head,
                    body,
                    offered,
                });
                for bytes in &reply.writes {
                    thread::sleep(reply.pause);
                    if driver.send(bytes).is_err() {
                        break 'connection;
                    }
                }
                match reply.then {
                    Then::Keep => {}
                    Then::Close => {
                        let _ = driver.close();
                        break;
                    }
                    Then::Drop => break,
                }
            }
        }
    });
    (address, seen)
}

fn serve(
    script: impl FnMut(usize, &[u8]) -> Reply + Send + 'static,
) -> (SocketAddr, mpsc::Receiver<Seen>) {
    serve_with(Setup::default(), script)
}

/// A server for one connection, which answers any request on it.
fn serve_once(setup: Setup) -> (SocketAddr, mpsc::Receiver<Seen>) {
    let setup = Setup {
        connections: 1,
        ..setup
    };
    serve_with(setup, |_, query| Reply::keep(ok(&answer(query, 1))))
}

/// The one connection of [`serve_once`] ended without a request. This waits for the server to be done with it, not for
/// a length of time in which a slow server might not have read the request yet.
fn assert_nothing_sent(seen: &mpsc::Receiver<Seen>) {
    let got = seen.recv_timeout(PATIENT).map(|seen| seen.head);
    assert_eq!(got, Err(RecvTimeoutError::Disconnected));
}

/// The answer to `query`: one A record, `192.0.2.last`, with a TTL of 60.
fn answer(query: &[u8], last: u8) -> Vec<u8> {
    let mut message = Message::decode(query).unwrap();
    message.header.qr = true;
    message.header.ra = true;
    message.additional.clear();
    let question = message.questions[0].clone();
    message.answers = vec![Record {
        name: question.name,
        class: Class::IN,
        ttl: Ttl::from_wire(60),
        rdata: Rdata::A([192, 0, 2, last].into()),
    }];
    message.encode(&EncodeOptions::default()).unwrap().bytes
}

fn http(status: &str, fields: &[&str], content: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
    for field in fields {
        out.extend_from_slice(field.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(content);
    out
}

const TYPE: &str = "Content-Type: application/dns-message";

/// A good response carrying `message`, with `fields` added.
fn ok_with(fields: &[&str], message: &[u8]) -> Vec<u8> {
    let length = format!("Content-Length: {}", message.len());
    let mut all = vec![TYPE, &length];
    all.extend_from_slice(fields);
    http("200 OK", &all, message)
}

fn ok(message: &[u8]) -> Vec<u8> {
    ok_with(&[], message)
}

fn chunked(fields: &[&str], content: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in content.chunks(7) {
        body.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        body.extend_from_slice(part);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"0\r\n\r\n");
    http("200 OK", fields, &body)
}

fn policy() -> Policy {
    Policy {
        attempts: 1,
        timeout: PATIENT,
        max_timeout: PATIENT,
        deadline: PATIENT,
        ..Policy::default()
    }
}

fn client_with(server: SocketAddr, policy: Policy) -> DohClient {
    let name = Some("dnskit.test".into());
    DohClient::new(server, name, DOH_PATH, vec![pin()], policy).unwrap()
}

fn client(server: SocketAddr) -> DohClient {
    client_with(server, policy())
}

fn name(text: &str) -> Name {
    Name::from_presentation(text).unwrap()
}

fn lookup(client: &mut DohClient, host: &str) -> Result<Answer, Failure> {
    client.resolve(name(host), Type::A).unwrap()
}

/// The last octet of the one address in an answer.
fn address(answer: &Answer) -> u8 {
    match answer.records.as_slice() {
        [
            Record {
                rdata: Rdata::A(a), ..
            },
        ] => a.octets()[3],
        other => panic!("{other:?}"),
    }
}

#[test]
fn doh_posts_padded_queries_with_id_zero_on_one_connection() {
    let (server, seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    let mut client = client(server);
    for host in ["one.example.test", "two.example.test"] {
        assert_eq!(address(&lookup(&mut client, host).unwrap()), 1);
        let request = seen.recv_timeout(PATIENT).unwrap();
        let port = server.port();
        assert_eq!(
            request.head,
            format!(
                "POST /dns-query HTTP/1.1\r\nHost: dnskit.test:{port}\r\n\
                 accept: application/dns-message\r\ncontent-type: application/dns-message\r\n\
                 Content-Length: 128\r\n\r\n"
            )
        );
        assert_eq!(request.body.len(), 128);
        assert_eq!(request.body[..2], [0, 0], "the DNS ID");
        assert_eq!(request.offered, [b"http/1.1".to_vec()]);
    }
    assert_eq!(client.connections(), 1);
}

#[test]
fn doh_names_the_address_in_host_without_a_server_name_and_posts_to_the_given_path() {
    let (server, seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    let mut client = DohClient::new(server, None, "/q/filter?x=1", vec![pin()], policy()).unwrap();
    lookup(&mut client, "one.example.test").unwrap();
    let head = seen.recv_timeout(PATIENT).unwrap().head;
    let start = format!("POST /q/filter?x=1 HTTP/1.1\r\nHost: {server}\r\n");
    assert!(head.starts_with(&start), "{head}");
}

#[test]
fn doh_accepts_the_other_framings_and_spellings() {
    type Make = fn(&[u8]) -> Reply;
    let cases: [(&str, Make); 5] = [
        ("chunked", |m| {
            Reply::keep(chunked(&[TYPE, "Transfer-Encoding: chunked"], m))
        }),
        ("close-delimited", |m| {
            Reply::then(http("200 OK", &[TYPE], m), Then::Close)
        }),
        ("interim", |m| {
            let mut bytes = http("100 Continue", &[], b"");
            bytes.extend_from_slice(&ok(m));
            Reply::keep(bytes)
        }),
        ("spelling", |m| {
            let length = format!("content-length: {}", m.len());
            let fields = ["content-TYPE: Application/DNS-Message ; x=y", &length];
            Reply::keep(http("200 Fine", &fields, m))
        }),
        ("identity", |m| {
            Reply::keep(ok_with(&["Content-Encoding: identity"], m))
        }),
    ];
    for (what, make) in cases {
        let (server, _seen) = serve(move |_, query| make(&answer(query, 1)));
        let mut client = client(server);
        let got = lookup(&mut client, "one.example.test");
        assert!(got.is_ok(), "{what}: {got:?} {:?}", client.last_error());
    }
}

type Make = Box<dyn Fn(&[u8]) -> Reply + Send>;

/// What a case is called, the server's reply to the query and what the client says about it.
type Case = (&'static str, Make, &'static str);
fn fixed(bytes: Vec<u8>) -> Make {
    Box::new(move |_| Reply::keep(bytes.clone()))
}
fn good(make: fn(&[u8]) -> Reply) -> Make {
    Box::new(move |query| make(&answer(query, 1)))
}
fn status(line: &'static str) -> Make {
    Box::new(move |query| {
        let message = answer(query, 1);
        let length = format!("Content-Length: {}", message.len());
        Reply::keep(http(line, &[TYPE, &length], &message))
    })
}
fn typed(fields: &'static [&'static str]) -> Make {
    Box::new(move |query| {
        let message = answer(query, 1);
        let length = format!("Content-Length: {}", message.len());
        let mut all = vec![length.as_str()];
        all.extend_from_slice(fields);
        Reply::keep(http("200 OK", &all, &message))
    })
}
/// Well framed responses that do not carry a DNS message.
fn unacceptable_heads() -> Vec<Case> {
    vec![
        ("not found", status("404 Not Found"), "HTTP status 404"),
        ("server error", status("500 Oops"), "HTTP status 500"),
        ("redirect", status("302 Found"), "HTTP status 302"),
        ("partial", status("206 Partial Content"), "HTTP status 206"),
        ("html", typed(&["Content-Type: text/html"]), "content type"),
        ("no type", typed(&[]), "content type"),
        (
            "two types",
            typed(&[TYPE, "Content-Type: text/html"]),
            "content type",
        ),
        (
            "coded",
            typed(&[TYPE, "Content-Encoding: gzip"]),
            "content coding",
        ),
        (
            "transfer coded",
            good(|m| Reply::keep(chunked(&[TYPE, "Transfer-Encoding: gzip, chunked"], m))),
            "transfer coding",
        ),
    ]
}

/// Responses `httpkit` refuses.
fn broken_framing() -> Vec<Case> {
    let endless_head = format!("X-Filler: {}", "a".repeat(20_000));
    vec![
        (
            "two framings",
            typed(&[TYPE, "Transfer-Encoding: chunked"]),
            "conflicting response framing",
        ),
        (
            "too long",
            fixed(http("200 OK", &[TYPE, "Content-Length: 65536"], b"")),
            "body exceeds the limit",
        ),
        (
            "too long in chunks",
            fixed(http(
                "200 OK",
                &[TYPE, "Transfer-Encoding: chunked"],
                b"10000\r\n",
            )),
            "body exceeds the limit",
        ),
        (
            "too long to the close",
            fixed(http("200 OK", &[TYPE], &vec![0; 65536])),
            "body exceeds the limit",
        ),
        (
            "bad length",
            fixed(http("200 OK", &[TYPE, "Content-Length: 1x"], b"")),
            "invalid Content-Length",
        ),
        (
            "not HTTP",
            fixed(b"SSH-2.0-hello\r\n\r\n".to_vec()),
            "status line",
        ),
        (
            "HTTP/2",
            fixed(b"HTTP/2.0 200 \r\n\r\n".to_vec()),
            "version",
        ),
        (
            "bare LF",
            fixed(b"HTTP/1.1 200 OK\n\n".to_vec()),
            "bare CR or LF",
        ),
        (
            "switching",
            fixed(http("101 Switching Protocols", &[], b"")),
            "protocol switch",
        ),
        (
            "endless head",
            fixed(http("200 OK", &[&endless_head], b"")),
            "head exceeds the limit",
        ),
        (
            "endless interim",
            fixed(b"HTTP/1.1 100 Continue\r\n\r\n".repeat(100)),
            "too many interim",
        ),
    ]
}

/// Content that is not the answer to the query.
fn wrong_messages() -> Vec<Case> {
    vec![
        (
            "not DNS",
            fixed(ok(b"nonsense")),
            "does not answer the query",
        ),
        ("empty", fixed(ok(b"")), "does not answer the query"),
        (
            "another question",
            Box::new(|_| {
                let other = [
                    &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
                    b"\x05other\x00\x00\x01\x00\x01",
                ]
                .concat();
                Reply::keep(ok(&answer(&other, 1)))
            }),
            "does not answer the query",
        ),
        (
            "another ID",
            good(|m| {
                let mut m = m.to_vec();
                m[1] = 1;
                Reply::keep(ok(&m))
            }),
            "does not answer the query",
        ),
    ]
}

/// Responses that end before they are whole.
fn cut_short() -> Vec<Case> {
    vec![
        (
            "cut short, closed cleanly",
            good(|m| {
                let mut bytes = ok(m);
                bytes.pop();
                Reply::then(bytes, Then::Close)
            }),
            "response ended early",
        ),
        (
            "cut short, dropped",
            good(|m| {
                let mut bytes = ok(m);
                bytes.pop();
                Reply::then(bytes, Then::Drop)
            }),
            "Truncated",
        ),
        (
            "delimited by a close without close_notify",
            good(|m| Reply::then(http("200 OK", &[TYPE], m), Then::Drop)),
            "Truncated",
        ),
        (
            "chunked without its end",
            good(|m| {
                let mut bytes = chunked(&[TYPE, "Transfer-Encoding: chunked"], m);
                bytes.truncate(bytes.len() - 5);
                Reply::then(bytes, Then::Close)
            }),
            "response ended early",
        ),
        (
            "nothing",
            Box::new(|_| Reply::then(Vec::new(), Then::Close)),
            "closed before a response",
        ),
    ]
}

#[test]
fn doh_rejects_hostile_and_unacceptable_responses() {
    let cases = [
        unacceptable_heads(),
        broken_framing(),
        wrong_messages(),
        cut_short(),
    ];
    for (what, make, expected) in cases.into_iter().flatten() {
        let (server, _seen) = serve(move |_, query| make(query));
        let mut client = client(server);
        let got = lookup(&mut client, "one.example.test");
        assert_eq!(got, Err(Failure::NoAnswer { rcode: None }), "{what}");
        let error = client.last_error().unwrap_or_default();
        assert!(error.contains(expected), "{what}: {error}");
        assert_eq!(client.connections(), 1, "{what}");
    }
}

#[test]
fn doh_takes_the_age_from_the_ttls() {
    for (fields, ttl) in [
        (&[][..], 60),
        (&["Age: 0"][..], 60),
        (&["Age: 25"][..], 35),
        (&["Age: 61"][..], 0),
        (&["Age: 10, 50"][..], 50),
        (&["Age: 10", "Age: 50"][..], 50),
        (&["Age: 99999999999999999999"][..], 0),
        (&["Age: -5"][..], 60),
        (&["Age: soon"][..], 60),
    ] {
        let (server, _seen) =
            serve(move |_, query| Reply::keep(ok_with(fields, &answer(query, 1))));
        let got = lookup(&mut client(server), "one.example.test").unwrap();
        assert_eq!(got.records[0].ttl.get(), ttl, "{fields:?}");
    }
}

#[test]
fn doh_takes_the_age_from_a_negative_answer() {
    let (server, _seen) = serve(|_, query| {
        let mut message = Message::decode(query).unwrap();
        message.header.qr = true;
        message.header.rcode = Rcode::NXDOMAIN;
        message.additional.clear();
        message.authority = vec![Record {
            name: name("example.test"),
            class: Class::IN,
            ttl: Ttl::from_wire(3600),
            rdata: Rdata::Soa(Soa {
                mname: name("ns.example.test"),
                rname: name("admin.example.test"),
                serial: 1,
                refresh: 2,
                retry: 3,
                expire: 4,
                minimum: 300,
            }),
        }];
        let bytes = message.encode(&EncodeOptions::default()).unwrap().bytes;
        Reply::keep(ok_with(&["Age: 250"], &bytes))
    });
    let got = lookup(&mut client(server), "one.example.test").unwrap();
    assert_eq!(got.rcode, Rcode::NXDOMAIN);
    assert_eq!(got.negative_ttl, Some(50));
}

/// Two lookups against a server whose first reply is made by `first`, waiting between them when asked to.
fn twice(first: fn(&[u8]) -> Reply, wait: bool) {
    let (server, _seen) = serve(move |number, query| {
        if number == 0 {
            first(query)
        } else {
            Reply::keep(ok(&answer(query, 2)))
        }
    });
    let mut client = client(server);
    assert_eq!(
        address(&lookup(&mut client, "one.example.test").unwrap()),
        1
    );
    if wait {
        thread::sleep(Duration::from_millis(300));
    }
    let second = lookup(&mut client, "two.example.test");
    assert_eq!(address(&second.unwrap()), 2, "wait {wait}");
    assert_eq!(client.connections(), 2, "wait {wait}");
}

#[test]
fn doh_opens_again_when_the_server_closed_between_requests() {
    for wait in [false, true] {
        twice(|q| Reply::then(ok(&answer(q, 1)), Then::Close), wait);
        twice(|q| Reply::then(ok(&answer(q, 1)), Then::Drop), wait);
    }
}

#[test]
fn doh_opens_again_after_connection_close_and_http_1_0() {
    twice(
        |q| Reply::keep(ok_with(&["Connection: close"], &answer(q, 1))),
        false,
    );
    twice(
        |q| {
            let mut bytes = ok(&answer(q, 1));
            bytes[7] = b'0';
            Reply::keep(bytes)
        },
        false,
    );
}

#[test]
fn doh_takes_no_second_response_for_the_next_query() {
    // In the same record as the answer, and in one of its own. The extra one answers the second question.
    fn extra() -> Vec<u8> {
        let query = [
            &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
            b"\x03two\x07example\x04test\x00\x00\x01\x00\x01",
        ]
        .concat();
        ok(&answer(&query, 9))
    }
    twice(
        |q| Reply::keep([ok(&answer(q, 1)), extra()].concat()),
        false,
    );
    twice(
        |q| Reply {
            writes: vec![ok(&answer(q, 1)), extra()],
            pause: Duration::from_millis(20),
            then: Then::Keep,
        },
        true,
    );
}

#[test]
fn doh_asks_again_when_a_kept_connection_ends_instead_of_answering() {
    for then in [Then::Close, Then::Drop] {
        for cut in [0, 20] {
            // The second request is read and then not answered, or answered in part.
            let (server, seen) = serve(move |number, query| {
                let mut bytes = ok(&answer(query, 1));
                if number == 1 {
                    bytes.truncate(cut);
                    return Reply::then(bytes, then);
                }
                Reply::keep(bytes)
            });
            let mut client = client(server);
            lookup(&mut client, "one.example.test").unwrap();
            lookup(&mut client, "two.example.test").unwrap();
            assert_eq!(client.connections(), 2);
            assert_eq!(seen.try_iter().count(), 3);
        }
    }
}

#[test]
fn doh_does_not_ask_again_after_an_error_status_on_a_kept_connection() {
    let (server, seen) = serve(|number, query| {
        if number == 0 {
            Reply::keep(ok(&answer(query, 1)))
        } else {
            Reply::keep(http("503 Busy", &["Content-Length: 0"], b""))
        }
    });
    let mut client = client(server);
    lookup(&mut client, "one.example.test").unwrap();
    assert!(lookup(&mut client, "two.example.test").is_err());
    assert_eq!(client.connections(), 1);
    assert_eq!(seen.try_iter().count(), 2);
}

/// A lookup that must fail, and not much after the two seconds the policy gives it.
fn gives_up(server: SocketAddr) {
    let policy = Policy {
        attempts: 2,
        timeout: Duration::from_secs(1),
        deadline: Duration::from_secs(2),
        ..Policy::default()
    };
    let mut client = client_with(server, policy);
    let started = Instant::now();
    let got = lookup(&mut client, "one.example.test");
    let took = started.elapsed();
    assert!(got.is_err(), "{got:?}");
    assert!(took >= Duration::from_millis(900), "took {took:?}");
    assert!(took < Duration::from_secs(5), "took {took:?}");
    assert_eq!(client.last_error(), Some("Timeout"));
}

#[test]
fn doh_gives_up_on_time_on_a_server_that_does_not_answer() {
    let (server, _seen) = serve(|_, _| Reply::keep(Vec::new()));
    gives_up(server);
}

#[test]
fn doh_gives_up_on_time_on_a_server_that_answers_an_octet_at_a_time() {
    let (server, _seen) = serve(|_, query| Reply {
        writes: ok(&answer(query, 1))
            .chunks(1)
            .map(<[u8]>::to_vec)
            .collect(),
        pause: Duration::from_millis(100),
        then: Then::Keep,
    });
    gives_up(server);
}

#[test]
fn doh_sends_nothing_to_a_server_with_another_key() {
    let (server, seen) = serve_once(Setup::default());
    let wrong = Pin::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let mut client = DohClient::new(server, None, DOH_PATH, vec![wrong], policy()).unwrap();
    let refused = client.resolve(name("one.example.test"), Type::A);
    assert_nothing_sent(&seen);
    assert!(
        matches!(&refused, Err(Error::Refused(Refusal::PinMismatch(p))) if *p == pin()),
        "{refused:?}"
    );
    assert_eq!(client.connections(), 0);
}

#[test]
fn doh_refuses_the_pinned_certificate_without_its_key() {
    let setup = Setup {
        key: OTHER_KEY,
        ..Setup::default()
    };
    let (server, seen) = serve_once(setup);
    let refused = client(server).resolve(name("one.example.test"), Type::A);
    assert_nothing_sent(&seen);
    assert!(
        matches!(refused, Err(Error::Refused(Refusal::Signature))),
        "{refused:?}"
    );
}

#[test]
fn doh_sends_nothing_to_a_server_that_speaks_only_h2() {
    let setup = Setup {
        alpn: vec![b"h2".to_vec()],
        ..Setup::default()
    };
    let (server, seen) = serve_once(setup);
    let mut client = client(server);
    assert!(lookup(&mut client, "one.example.test").is_err());
    assert_nothing_sent(&seen);
    let error = client.last_error().unwrap_or_default();
    assert!(error.contains("NoApplicationProtocol"), "{error}");
    assert_eq!(client.connections(), 0);
}

#[test]
fn doh_speaks_to_a_server_that_answers_no_alpn() {
    let setup = Setup {
        alpn: Vec::new(),
        ..Setup::default()
    };
    let (server, _seen) = serve_with(setup, |_, query| Reply::keep(ok(&answer(query, 1))));
    lookup(&mut client(server), "one.example.test").unwrap();
}

#[test]
fn doh_never_speaks_in_the_clear() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, received) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENT)).unwrap();
        let mut all = vec![0; 4096];
        let n = stream.read(&mut all).unwrap();
        all.truncate(n);
        let _ = stream.write_all(&http("200 OK", &["Content-Length: 0"], b""));
        let _ = stream.read_to_end(&mut all);
        let _ = sender.send(all);
    });
    assert!(lookup(&mut client(address), "one.example.test").is_err());
    let all = received.recv_timeout(PATIENT).unwrap();
    assert_eq!(all.first(), Some(&22), "a TLS handshake record");
    assert!(!all.windows(4).any(|w| w == b"POST"));
}

/// A server that sends its answer with the first octets of a second response's record, and the rest of that record
/// only once the next request has arrived. `TcpDriver` writes whole records, so this one drives the engine itself.
fn serve_half_a_record() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        let mut number = 0;
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let key::PrivateKey::P256(key) = key::from_pem(KEY).unwrap() else {
                panic!("a P-256 key");
            };
            let config = ServerConfig {
                certificate_chain: vec![certificate()],
                alpn: vec![b"http/1.1".to_vec()],
                ..ServerConfig::default()
            };
            let inputs = random::server_inputs(&config.groups).unwrap();
            let mut server = Server::new(config, inputs, EcdsaSigner::p256(key)).unwrap();
            let mut held = Vec::new();
            let mut buffer = vec![0; 65536];
            loop {
                let n = match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                server.handle_input(&buffer[..n]).unwrap();
                let flight = server.take_output();
                stream.write_all(&flight).unwrap();
                while let Some(event) = server.poll_event() {
                    let tlskit::tls13::Event::ApplicationData(data) = event else {
                        continue;
                    };
                    let Some((_, body)) = request(&data) else {
                        continue;
                    };
                    let mut out = Vec::new();
                    if !held.is_empty() {
                        out.append(&mut held);
                    } else if number == 0 {
                        server
                            .send_application_data(&ok(&answer(&body, 1)))
                            .unwrap();
                        out = server.take_output();
                        server.send_application_data(&ok(&answer_two())).unwrap();
                        held = server.take_output();
                        out.extend(held.drain(..3));
                    } else {
                        server
                            .send_application_data(&ok(&answer(&body, 2)))
                            .unwrap();
                        out = server.take_output();
                    }
                    // The client may have dropped this connection already.
                    let _ = stream.write_all(&out);
                    number += 1;
                }
            }
        }
    });
    address
}

/// An answer to the question for `two.example.test`, made before it is asked.
fn answer_two() -> Vec<u8> {
    let query = [
        &[0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0][..],
        b"\x03two\x07example\x04test\x00\x00\x01\x00\x01",
    ]
    .concat();
    answer(&query, 9)
}

#[test]
fn doh_drops_a_connection_holding_part_of_a_record() {
    let mut client = client(serve_half_a_record());
    assert_eq!(
        address(&lookup(&mut client, "one.example.test").unwrap()),
        1
    );
    thread::sleep(Duration::from_millis(100));
    assert_eq!(
        address(&lookup(&mut client, "two.example.test").unwrap()),
        2
    );
    assert_eq!(client.connections(), 2);
}

#[test]
fn doh_refuses_what_it_cannot_send() {
    let server = "127.0.0.1:443".parse().unwrap();
    let client_for = |sni: Option<&str>, path: &str, pins: Vec<Pin>| {
        DohClient::new(server, sni.map(Into::into), path, pins, Policy::default())
    };
    for path in [
        "",
        "dns-query",
        "/a b",
        "/a\r\nX: y",
        "/dns-query{?dns}",
        "/#",
    ] {
        let result = client_for(None, path, vec![pin()]);
        assert!(matches!(result, Err(Error::Config(_))), "{path:?}");
    }
    for sni in [
        "",
        "dns.example.test.",
        "dns example",
        "a/b",
        "dns.example.test:443",
        "[::1]",
    ] {
        let result = client_for(Some(sni), DOH_PATH, vec![pin()]);
        assert!(matches!(result, Err(Error::Config(_))), "{sni:?}");
    }
    assert!(matches!(
        client_for(None, DOH_PATH, Vec::new()),
        Err(Error::Config(_))
    ));
}

/// A query for `host`, as a caller that makes its own would send it: the ID it likes, recursion desired, no padding.
fn query_for(id: u16, host: &str) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.split('.') {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.extend_from_slice(&[0, 0, 1, 0, 1]);
    bytes
}

#[test]
fn doh_exchange_sends_the_query_with_id_zero_and_gives_the_reply_the_queries_id() {
    let (server, seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    let query = query_for(0xBEEF, "one.example.test");
    let reply = client(server).exchange(&query, PATIENT).unwrap();
    // On the wire the ID is 0 and nothing else is changed: no padding is added either.
    let wire = seen.recv_timeout(PATIENT).unwrap().body;
    assert_eq!(wire[..2], [0, 0]);
    assert_eq!(wire[2..], query[2..]);
    // The server answered with ID 0; the caller gets its own back, and the rest as it was.
    assert_eq!(reply.age, 0);
    assert_eq!(reply.message[..2], [0xBE, 0xEF]);
    assert_eq!(reply.message[2..], answer(&wire, 1)[2..]);
    // A server that answers with some other ID gets the same.
    let (server, _seen) = serve(|_, query| {
        let mut message = answer(query, 1);
        message[..2].copy_from_slice(&[0x12, 0x34]);
        Reply::keep(ok(&message))
    });
    let reply = client(server).exchange(&query, PATIENT).unwrap();
    assert_eq!(reply.message[..2], [0xBE, 0xEF]);
}

#[test]
fn doh_exchange_keeps_the_ttls_and_reports_the_age() {
    let (server, _seen) = serve(|_, query| Reply::keep(ok_with(&["Age: 25"], &answer(query, 1))));
    let query = query_for(7, "one.example.test");
    let mut reply = client(server).exchange(&query, PATIENT).unwrap();
    assert_eq!(reply.age, 25);
    let ttl_at = reply.message.len() - 4 - 2 - 4;
    assert_eq!(reply.message[ttl_at..ttl_at + 4], 60u32.to_be_bytes());
    assert!(reply.reduce_ttls());
    assert_eq!(reply.age, 0);
    assert_eq!(reply.message[ttl_at..ttl_at + 4], 35u32.to_be_bytes());
}

#[test]
fn doh_exchange_uses_one_connection_and_opens_another_when_the_server_closed() {
    let (server, seen) = serve(|number, query| {
        let bytes = ok(&answer(query, 1));
        if number == 1 {
            Reply::then(bytes, Then::Close)
        } else {
            Reply::keep(bytes)
        }
    });
    let mut client = client(server);
    for (n, expected) in [(1, 1), (2, 1), (3, 2)] {
        let reply = client
            .exchange(&query_for(n, "one.example.test"), PATIENT)
            .unwrap();
        assert_eq!(reply.message[..2], n.to_be_bytes());
        assert_eq!(client.connections(), expected, "query {n}");
    }
    assert_eq!(seen.try_iter().count(), 3);
}

#[test]
fn doh_exchange_sends_nothing_to_a_server_with_another_key() {
    let (server, seen) = serve_once(Setup::default());
    let wrong = Pin::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let mut client = DohClient::new(server, None, DOH_PATH, vec![wrong], policy()).unwrap();
    let refused = client.exchange(&query_for(1, "one.example.test"), PATIENT);
    assert_nothing_sent(&seen);
    assert!(
        matches!(&refused, Err(ExchangeError::Refused(Refusal::PinMismatch(p))) if *p == pin()),
        "{refused:?}"
    );
    assert_eq!(client.connections(), 0);
}

#[test]
fn doh_exchange_gives_up_when_the_time_is_up() {
    let (server, _seen) = serve(|_, _| Reply::keep(Vec::new()));
    let mut client = client(server);
    let started = Instant::now();
    let got = client.exchange(
        &query_for(1, "one.example.test"),
        Duration::from_millis(600),
    );
    let took = started.elapsed();
    assert!(matches!(got, Err(ExchangeError::Failed(_))), "{got:?}");
    assert!(took >= Duration::from_millis(500), "took {took:?}");
    assert!(took < Duration::from_secs(3), "took {took:?}");
    assert_eq!(client.last_error(), Some("Timeout"));
}

/// The exchange failed because the response came and was not one to take, which `is_err` alone does not say.
fn assert_turned_away(got: &Result<dnskit_tls::Reply, ExchangeError>, what: &str) {
    assert!(
        matches!(got, Err(ExchangeError::Failed(why)) if why.contains("does not answer the query")),
        "{what}: {got:?}"
    );
}

#[test]
fn doh_exchange_turns_away_what_resolve_turns_away() {
    let (server, _seen) = serve(|_, _| Reply::keep(http("503 Busy", &["Content-Length: 0"], b"")));
    let mut client = client(server);
    let got = client.exchange(&query_for(1, "one.example.test"), PATIENT);
    assert!(
        matches!(&got, Err(ExchangeError::Failed(w)) if w.contains("503")),
        "{got:?}"
    );
    // Not a DNS message at all: shorter than an ID.
    let (server, _seen) = serve(|_, _| Reply::keep(ok(&[1])));
    let got = self::client(server).exchange(&query_for(1, "one.example.test"), PATIENT);
    assert_turned_away(&got, "one octet");
    // And a query that is not a message.
    let got = self::client(server).exchange(&[1], PATIENT);
    assert!(matches!(got, Err(ExchangeError::Failed(_))), "{got:?}");
}

#[test]
fn doh_exchange_drops_a_connection_holding_part_of_a_record() {
    let mut client = client(serve_half_a_record());
    let one = client
        .exchange(&query_for(11, "one.example.test"), PATIENT)
        .unwrap();
    assert_eq!(Message::decode(&one.message).unwrap().header.id, 11);
    thread::sleep(Duration::from_millis(100));
    let two = client
        .exchange(&query_for(22, "two.example.test"), PATIENT)
        .unwrap();
    let two = Message::decode(&two.message).unwrap();
    assert_eq!(two.header.id, 22);
    assert!(matches!(two.answers[0].rdata, Rdata::A(a) if a.octets()[3] == 2));
    assert_eq!(client.connections(), 2);
}

#[test]
fn pin_observe_gives_the_pin_of_the_key_that_signs_the_handshake() {
    let (server, _seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    let observed = Pin::observe(server, None, PATIENT);
    assert_eq!(observed, Ok(pin()));
    let setup = Setup {
        key: OTHER_KEY,
        ..Setup::default()
    };
    let (server, _seen) = serve_with(setup, |_, query| Reply::keep(ok(&answer(query, 1))));
    assert!(Pin::observe(server, None, PATIENT).is_err());
}

#[test]
fn pin_observe_refuses_a_server_name_with_a_port() {
    // TLS would take it for an address, send no SNI and so perhaps be shown another certificate's key.
    let (server, _seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    let observed = Pin::observe(server, Some("dns.example:443".into()), PATIENT);
    assert!(
        matches!(&observed, Err(why) if why.contains("neither a host name nor an address")),
        "{observed:?}"
    );
    // An IPv6 address has colons and is a name TLS knows what to do with.
    assert_eq!(Pin::observe(server, Some("::1".into()), PATIENT), Ok(pin()));
}

#[test]
fn pin_observe_does_not_panic_on_a_timeout_the_clock_cannot_add() {
    // `Instant::now() + Duration::MAX` overflows; the wait is bounded as `exchange` bounds it.
    let (server, _seen) = serve(|_, query| Reply::keep(ok(&answer(query, 1))));
    assert_eq!(Pin::observe(server, None, Duration::MAX), Ok(pin()));
}

#[test]
fn doh_exchange_does_not_take_an_echo_or_a_reply_to_another_question() {
    let query = query_for(5, "one.example.test");
    let (server, _seen) = serve(|_, query| Reply::keep(ok(query)));
    assert_turned_away(&client(server).exchange(&query, PATIENT), "an echo");
    let (server, _seen) = serve(|_, query| {
        let mut other = answer(query, 1);
        other[13..16].copy_from_slice(b"two");
        Reply::keep(ok(&other))
    });
    assert_turned_away(&client(server).exchange(&query, PATIENT), "another name");
    // The same question in other case is the answer.
    let (server, _seen) = serve(|_, query| {
        let mut same = answer(query, 1);
        same[13..16].copy_from_slice(b"ONE");
        Reply::keep(ok(&same))
    });
    assert!(client(server).exchange(&query, PATIENT).is_ok());
}

/// A response header alone, ID 0, with the given RCODE and no question.
fn bare(rcode: u8) -> [u8; 12] {
    [0, 0, 0x81, 0x80 | rcode, 0, 0, 0, 0, 0, 0, 0, 0]
}

/// What a test server answers with.
type Answerer = fn(usize, &[u8]) -> Reply;

#[test]
fn doh_exchange_takes_an_error_that_has_no_question() {
    let query = query_for(5, "one.example.test");
    let cases: [(u8, Answerer); 5] = [
        (1, |_, _| Reply::keep(ok(&bare(1)))),
        (2, |_, _| Reply::keep(ok(&bare(2)))),
        (3, |_, _| Reply::keep(ok(&bare(3)))),
        (4, |_, _| Reply::keep(ok(&bare(4)))),
        (5, |_, _| Reply::keep(ok(&bare(5)))),
    ];
    for (rcode, make) in cases {
        let (server, _seen) = serve(make);
        let got = client(server).exchange(&query, PATIENT).unwrap();
        assert_eq!(got.message[..2], [0, 5], "{rcode}");
        assert_eq!(got.message[3] & 0x0f, rcode);
    }
    // NOERROR with no question is refused, and so is an error with QR clear.
    let (server, _seen) = serve(|_, _| Reply::keep(ok(&bare(0))));
    assert_turned_away(&client(server).exchange(&query, PATIENT), "NOERROR");
    let (server, _seen) = serve(|_, _| {
        let mut message = bare(5);
        message[2] = 0x01;
        Reply::keep(ok(&message))
    });
    assert_turned_away(&client(server).exchange(&query, PATIENT), "QR clear");
}

#[test]
fn doh_exchange_sends_no_query_that_is_not_a_dns_message_long() {
    let (server, seen) = serve(|_, _| Reply::keep(ok(&bare(0))));
    let mut client = client(server);
    let header = [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for length in [0, 1, 2, 11] {
        let got = client.exchange(&header[..length], PATIENT);
        assert!(
            matches!(&got, Err(ExchangeError::Failed(why)) if why.contains("shorter")),
            "{length}: {got:?}"
        );
    }
    let mut long = query_for(2, "one.example.test");
    long.resize(65_536, 0);
    let got = client.exchange(&long, PATIENT);
    assert!(
        matches!(&got, Err(ExchangeError::Failed(why)) if why.contains("longer")),
        "{got:?}"
    );
    assert_eq!(client.connections(), 0);
    assert!(seen.try_recv().is_err());
    // Twelve octets are a header, and go.
    assert!(client.exchange(&header, PATIENT).is_ok());
    assert_eq!(seen.recv_timeout(PATIENT).unwrap().body.len(), 12);
}

#[test]
fn doh_exchange_sends_a_query_of_65535_octets() {
    let (server, _seen) = serve(|_, query| {
        let mut message = answer(&query_for(0, "one.example.test"), 1);
        message[..2].copy_from_slice(&query[..2]);
        Reply::keep(ok(&message))
    });
    let mut query = query_for(7, "one.example.test");
    query.resize(65_535, 0);
    let got = client(server).exchange(&query, PATIENT);
    assert!(got.is_ok(), "{got:?}");
}

#[test]
fn doh_exchange_keeps_why_it_refused_a_query_as_the_last_error() {
    let mut client = client("127.0.0.1:9".parse().unwrap());
    assert!(client.exchange(&[0; 3], PATIENT).is_err());
    assert!(client.last_error().is_some_and(|e| e.contains("shorter")));
}

#[test]
fn doh_exchange_does_not_take_an_error_with_another_question_or_two() {
    for (label, edit) in [
        (
            "another question",
            (|m: &mut Vec<u8>| {
                m[13..16].copy_from_slice(b"two");
                m[3] |= 2;
            }) as fn(&mut Vec<u8>),
        ),
        ("two questions", |m: &mut Vec<u8>| m[5] = 2),
    ] {
        let (server, _seen) = serve(move |_, query| {
            let mut message = answer(query, 1);
            edit(&mut message);
            Reply::keep(ok(&message))
        });
        let got = client(server).exchange(&query_for(7, "one.example.test"), PATIENT);
        assert_turned_away(&got, label);
    }
}

#[test]
fn a_reply_with_no_age_is_left_alone_and_one_that_cannot_be_aged_keeps_its_age() {
    let mut reply = dnskit_tls::Reply {
        message: vec![0; 3],
        age: 0,
    };
    assert!(reply.reduce_ttls());
    reply.age = 5;
    assert!(!reply.reduce_ttls());
    assert_eq!((reply.message, reply.age), (vec![0; 3], 5));
}
