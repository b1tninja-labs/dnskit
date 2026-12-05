//! A simulated network for the sim.* rows: a test-owned clock (a plain counter, never `std::time`), datagrams that
//! take one tick to arrive, a byte pipe standing in for one TCP connection, and a server node that is nothing but
//! [`Responder::handle`] plus the stream framer. Nothing here opens a socket or reads a real clock.
//!
//! Include with `#[path = "lab/mod.rs"] mod lab;` and `#[path = "sim/mod.rs"] mod sim;` at the crate root of the test.
#![allow(dead_code)] // each test crate uses a different part of this module

use dnskit::client::{Outcome, PendingSet, Transport};
use dnskit::server::{Reply, RequestContext, Responder};
use dnskit::stream::{Reassembler, frame};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub fn addr(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
}

/// The stub client's socket.
pub fn client_addr() -> SocketAddr {
    addr(1, 40_000)
}

/// The responder's socket.
pub fn server_addr() -> SocketAddr {
    addr(53, 53)
}

/// A third party that can spoof datagrams.
pub fn attacker_addr() -> SocketAddr {
    addr(66, 53)
}

/// The fake clock: a counter the test advances. One tick is one unit of simulated time.
#[derive(Debug, Clone, Default)]
pub struct Clock(u64);

impl Clock {
    pub fn now(&self) -> u64 {
        self.0
    }
    pub fn advance(&mut self, ticks: u64) -> u64 {
        self.0 += ticks;
        self.0
    }
}

/// Ticks a datagram spends in flight.
pub const LATENCY: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    pub deliver_at: u64,
    pub from: SocketAddr,
    pub to: SocketAddr,
    pub bytes: Vec<u8>,
}

/// One UDP network with one responder on it. Every datagram addressed to the server is handled and the reply goes
/// back to the datagram's source address, which is all a UDP server can do.
pub struct UdpSim<'a> {
    pub clock: Clock,
    server: &'a Responder,
    in_flight: Vec<Datagram>,
    /// Every datagram the server sent, in order, with the tick it left.
    pub server_out: Vec<(u64, Datagram)>,
    /// How many datagrams the server received.
    pub server_in: usize,
}

impl<'a> UdpSim<'a> {
    pub fn new(server: &'a Responder) -> Self {
        Self {
            clock: Clock::default(),
            server,
            in_flight: Vec::new(),
            server_out: Vec::new(),
            server_in: 0,
        }
    }

    /// Put a datagram on the wire now; it arrives `LATENCY` ticks later.
    pub fn send(&mut self, from: SocketAddr, to: SocketAddr, bytes: &[u8]) {
        self.in_flight.push(Datagram {
            deliver_at: self.clock.now() + LATENCY,
            from,
            to,
            bytes: bytes.to_vec(),
        });
    }

    /// Advance one tick. Datagrams due for the server are handled (replies are queued); datagrams due for anyone
    /// else are returned to the caller, in the order they were sent.
    pub fn tick(&mut self) -> Vec<Datagram> {
        let now = self.clock.advance(1);
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.in_flight)
            .into_iter()
            .partition(|d| d.deliver_at <= now);
        self.in_flight = later;
        let mut out = Vec::new();
        for d in due {
            if d.to == server_addr() {
                self.server_in += 1;
                if let Reply::Send(bytes) = self.server.handle(&d.bytes, &RequestContext::udp()) {
                    let reply = Datagram {
                        deliver_at: now + LATENCY,
                        from: server_addr(),
                        to: d.from,
                        bytes,
                    };
                    self.server_out.push((now, reply.clone()));
                    self.in_flight.push(reply);
                }
            } else {
                out.push(d);
            }
        }
        out
    }

    /// Tick until `deadline` (a clock value), feeding every datagram that reaches the client into `pending`.
    /// Returns `(tick, from, outcome)` for each.
    pub fn run_client(
        &mut self,
        pending: &mut PendingSet<SocketAddr>,
        deadline: u64,
    ) -> Vec<(u64, SocketAddr, Outcome)> {
        let mut seen = Vec::new();
        while self.clock.now() < deadline {
            for d in self.tick() {
                if d.to == client_addr() {
                    let o = pending.accept(&d.from, Transport::Udp, &d.bytes);
                    seen.push((self.clock.now(), d.from, o));
                }
            }
        }
        seen
    }
}

/// One direction of a TCP connection: octets go in, and come out in reads of whatever size the test chooses.
#[derive(Debug, Clone, Default)]
pub struct Pipe {
    buf: Vec<u8>,
    pos: usize,
    closed: bool,
}

impl Pipe {
    pub fn write(&mut self, bytes: &[u8]) {
        assert!(!self.closed, "write after close");
        self.buf.extend_from_slice(bytes);
    }
    pub fn close(&mut self) {
        self.closed = true;
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }
    /// Up to `n` octets; empty when nothing is waiting.
    pub fn read(&mut self, n: usize) -> Vec<u8> {
        let end = self.pos.saturating_add(n).min(self.buf.len());
        let out = self.buf[self.pos..end].to_vec();
        self.pos = end;
        out
    }
    pub fn pending(&self) -> usize {
        self.buf.len() - self.pos
    }
    /// Everything ever written, for asserting what crossed the wire.
    pub fn written(&self) -> &[u8] {
        &self.buf
    }
}

/// The server end of one TCP connection: a `Reassembler` in front of the responder, framed replies out.
pub struct TcpServer<'a> {
    responder: &'a Responder,
    reassembler: Reassembler,
    /// Messages the server decided not to answer (a response, a runt).
    pub dropped: usize,
    /// Set when the framing broke and the server closed the connection.
    pub closed_on_error: bool,
}

impl<'a> TcpServer<'a> {
    pub fn new(responder: &'a Responder) -> Self {
        Self {
            responder,
            reassembler: Reassembler::default(),
            dropped: 0,
            closed_on_error: false,
        }
    }

    pub fn reassembler(&self) -> &Reassembler {
        &self.reassembler
    }

    /// Read everything waiting on `inbound` and write each reply to `outbound`. Returns messages answered.
    pub fn serve(&mut self, inbound: &mut Pipe, outbound: &mut Pipe, read_size: usize) -> usize {
        let mut answered = 0;
        loop {
            let chunk = inbound.read(read_size);
            if chunk.is_empty() {
                return answered;
            }
            let mut input: &[u8] = &chunk;
            loop {
                match self.reassembler.next_message(&mut input) {
                    Ok(Some(msg)) => match self.responder.handle(&msg, &RequestContext::tcp()) {
                        Reply::Send(bytes) => {
                            outbound.write(&frame(&bytes).expect("reply fits a frame"));
                            answered += 1;
                        }
                        Reply::Drop(_) => self.dropped += 1,
                    },
                    Ok(None) => break,
                    Err(_) => {
                        self.closed_on_error = true;
                        outbound.close();
                        return answered;
                    }
                }
            }
        }
    }
}

/// Read every complete message waiting on `pipe`, `read_size` octets at a time.
pub fn drain_messages(pipe: &mut Pipe, re: &mut Reassembler, read_size: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let chunk = pipe.read(read_size);
        if chunk.is_empty() {
            return out;
        }
        let mut input: &[u8] = &chunk;
        while let Some(m) = re.next_message(&mut input).expect("well-framed stream") {
            out.push(m);
        }
    }
}
