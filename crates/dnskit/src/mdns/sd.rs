//! DNS-based service discovery (RFC 6763) over one-shot queries.

use core::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use super::engine::{self, Bounded, Engine, sourced};
use super::{Accepted, Datagram, Error, Ignore, Link, Negative, Options, Outgoing, Provenance};
use crate::wire::{Name, Rdata, Record, Type};

/// The most address queries [`Resolve::follow_up`] makes between two calls of [`Resolve::start`].
const MAX_ADDRESS_QUERIES: usize = 32;
/// The most of them for the SRV records of one sender.
const MAX_QUERIES_PER_SENDER: usize = 8;
/// The most TXT records [`Resolve`] keeps.
const MAX_TEXTS: usize = 16;

/// A service type: the two labels of `_ipp._tcp` (RFC 6763 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceType {
    /// The two labels, as a name.
    labels: Name,
}

impl ServiceType {
    /// Read `_service._tcp` or `_service._udp`.
    ///
    /// # Errors
    /// [`Error::Service`] for anything else.
    pub fn new(text: &str) -> Result<Self, Error> {
        let labels = Name::from_presentation(text).map_err(|_| Error::Service)?;
        let parts: Vec<&[u8]> = labels.labels().collect();
        let &[service, protocol] = parts.as_slice() else {
            return Err(Error::Service);
        };
        let known =
            protocol.eq_ignore_ascii_case(b"_tcp") || protocol.eq_ignore_ascii_case(b"_udp");
        if service.len() < 2 || service.first() != Some(&b'_') || !known {
            return Err(Error::Service);
        }
        Ok(Self { labels })
    }

    /// The first two labels of `name`, whatever they are.
    fn first_two(name: &Name) -> Option<Self> {
        let mut labels = name.labels();
        let two = [labels.next()?, labels.next()?];
        Some(Self {
            labels: Name::from_labels(two).ok()?,
        })
    }

    /// The name to browse: the service type in `domain`.
    ///
    /// # Errors
    /// [`Error::Name`] when the result is too long.
    pub fn in_domain(&self, domain: &Name) -> Result<Name, Error> {
        Ok(Name::from_labels(
            self.labels.labels().chain(domain.labels()),
        )?)
    }

    /// The full name of an instance: `instance` as one label, whatever it holds, before the service type and `domain`.
    ///
    /// # Errors
    /// [`Error::Name`] when the label is empty or over 63 octets, or the name too long.
    pub fn instance(&self, instance: &[u8], domain: &Name) -> Result<Name, Error> {
        let labels = core::iter::once(instance)
            .chain(self.labels.labels())
            .chain(domain.labels());
        Ok(Name::from_labels(labels)?)
    }
}

impl fmt::Display for ServiceType {
    /// The two labels, escaped, with no final dot.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.labels.to_string();
        f.write_str(text.strip_suffix('.').unwrap_or(&text))
    }
}

/// An instance found by browsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance {
    name: Name,
    provenance: Provenance,
}

impl Instance {
    /// The full Service Instance Name, to give to [`Resolve::new`].
    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }

    /// The `<Instance>` label, its bytes as received: dots, spaces and anything else included (RFC 6763 4.1.1).
    #[must_use]
    pub fn label(&self) -> &[u8] {
        self.name.labels().next().unwrap_or_default()
    }

    /// Whether the label holds an ASCII control character, which RFC 6763 4.1.1 forbids. Do not print
    /// [`Instance::label`] raw when it does.
    #[must_use]
    pub fn has_control_char(&self) -> bool {
        self.label().iter().any(u8::is_ascii_control)
    }

    /// The full name as one string, escaped so that the label boundaries stay (RFC 6763 4.3). Octets outside `!` to
    /// `~` are written `\DDD`, so it is safe to print, and [`Name::from_presentation`] reads it back.
    #[must_use]
    pub fn escaped(&self) -> String {
        self.name.to_string()
    }

    /// Where it came from.
    #[must_use]
    pub fn provenance(&self) -> Provenance {
        self.provenance
    }
}

/// Browsing: every instance of a service that answers (RFC 6763 4).
pub struct Browse {
    engine: Engine,
    name: Name,
    found: Bounded<Instance>,
}

impl Browse {
    /// Prepare the PTR query for `service` in `domain`. Nothing is sent until [`Browse::start`].
    ///
    /// # Errors
    /// [`Error::NotLinkLocal`] for a domain multicast DNS does not serve, [`Error::NotUtf8`] for a label that is not
    /// UTF-8, [`Error::Name`] for too long a name.
    pub fn new(service: &ServiceType, domain: &Name, options: Options) -> Result<Self, Error> {
        let name = service.in_domain(domain)?;
        engine::askable(&name)?;
        let mut engine = Engine::new(options);
        engine.add(name.clone(), Type::PTR);
        let found = Bounded::new(engine.max_results());
        Ok(Self {
            engine,
            name,
            found,
        })
    }

    /// The query for each link. Calling it again sends it again.
    pub fn start(&mut self, links: &[Link], now: Duration) -> Vec<Outgoing> {
        self.engine.send_all(links, now)
    }

    /// Take in a datagram.
    ///
    /// # Errors
    /// [`Ignore`] says why the datagram was dropped.
    pub fn receive(&mut self, datagram: &Datagram<'_>, now: Duration) -> Result<Accepted, Ignore> {
        let inbound = self.engine.receive(datagram, now)?;
        Ok(inbound.deliver(|records, from| self.take(records, from)))
    }

    /// Take in the answer to a TCP query [`Browse::receive`] asked for.
    ///
    /// # Errors
    /// [`Ignore`] says why the message was dropped.
    pub fn receive_tcp(
        &mut self,
        message: &[u8],
        peer: SocketAddr,
        interface: u32,
        now: Duration,
    ) -> Result<(), Ignore> {
        let inbound = self.engine.receive_tcp(message, peer, interface, now)?;
        inbound.deliver(|records, from| self.take(records, from));
        Ok(())
    }

    fn take(&mut self, records: &[Record], provenance: Provenance) {
        for record in records {
            let Rdata::Ptr(target) = &record.rdata else {
                continue;
            };
            // An instance label and something after it. RFC 6763 4.2 warns against assuming the rest.
            if record.name != self.name || target.labels().nth(1).is_none() {
                continue;
            }
            let instance = Instance {
                name: target.clone(),
                provenance,
            };
            self.found.update(instance, record.ttl.get() == 0, |a, b| {
                a.provenance.interface == b.provenance.interface && a.name == b.name
            });
        }
    }

    /// The instances, each once for each interface, in the order first heard of.
    ///
    /// A goodbye (RFC 6762 10.1) takes back only what its own sender said. When the list is full, a sender that holds
    /// less of it than another takes a place from that other.
    #[must_use]
    pub fn instances(&self) -> &[Instance] {
        &self.found.items
    }

    /// How many were left out because the list was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.found.dropped
    }
}

/// An SRV record of the instance being resolved (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Lower is tried first.
    pub priority: u16,
    /// The share among those of one priority.
    pub weight: u16,
    /// The port.
    pub port: u16,
    /// The host; the root name means the service is not available.
    pub target: Name,
    /// Where the record came from.
    pub provenance: Provenance,
}

/// A TXT record of the instance being resolved. Its strings are as received: the key and value rules of RFC 6763 6 are
/// not applied here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    /// The character-strings.
    pub strings: Vec<Vec<u8>>,
    /// Where the record came from.
    pub provenance: Provenance,
}

/// An address of a target host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// The host.
    pub host: Name,
    /// The address. A link-local IPv6 address means something only with `provenance.interface`.
    pub ip: IpAddr,
    /// Where the record came from.
    pub provenance: Provenance,
}

/// Resolving one instance: its SRV and TXT records, then the addresses of the SRV targets (RFC 6763 5 and 12).
pub struct Resolve {
    engine: Engine,
    name: Name,
    servers: Bounded<Server>,
    texts: Bounded<Text>,
    addresses: Bounded<Address>,
    negatives: Bounded<Negative>,
    /// The sender charged for each address query since the last start.
    queried_for: Vec<(IpAddr, u32)>,
}

impl Resolve {
    /// Prepare the SRV and TXT queries for the instance `name`. Nothing is sent until [`Resolve::start`].
    ///
    /// # Errors
    /// [`Error::Instance`] for a name of one label or none, [`Error::NotLinkLocal`] for a name multicast DNS does not
    /// serve, [`Error::NotUtf8`] for a label that is not UTF-8.
    pub fn new(name: &Name, options: Options) -> Result<Self, Error> {
        if name.labels().nth(1).is_none() {
            return Err(Error::Instance);
        }
        engine::askable(name)?;
        let mut engine = Engine::new(options);
        engine.add(name.clone(), Type::SRV);
        engine.add(name.clone(), Type::TXT);
        let max = engine.max_results();
        Ok(Self {
            engine,
            name: name.clone(),
            servers: Bounded::new(max),
            texts: Bounded::new(max.min(MAX_TEXTS)),
            addresses: Bounded::new(max),
            negatives: Bounded::new(max),
            queried_for: Vec::new(),
        })
    }

    /// The SRV and TXT queries for each link. Calling it again sends those two again, and lets
    /// [`Resolve::follow_up`] make as many queries again.
    pub fn start(&mut self, links: &[Link], now: Duration) -> Vec<Outgoing> {
        self.queried_for.clear();
        let mut out = self.engine.send(0, links, now);
        out.extend(self.engine.send(1, links, now));
        out
    }

    /// The A and AAAA queries for targets whose addresses no reply has given or denied ([`Resolve::negatives`]), each
    /// once. Only the sender of an SRV record can say so for its target: what another host claims does not stop the
    /// query. The number of queries is bounded, and the records of one sender get a part of it only. Call it after taking in replies and send what it returns; give the additional records of other replies
    /// the time to arrive first.
    ///
    /// A target outside the link-local domains is not asked about over multicast: resolve it with
    /// [`crate::client::stub`].
    pub fn follow_up(&mut self, now: Duration) -> Vec<Outgoing> {
        let mut out = Vec::new();
        for (at, server) in self.servers.items.iter().enumerate() {
            let host = &server.target;
            let interface = server.provenance.interface;
            if host.is_root() || engine::askable(host).is_err() {
                continue;
            }
            for qtype in [Type::A, Type::AAAA] {
                if self.engine.was_asked(host, qtype, interface) {
                    continue;
                }
                // The first sender of the SRV record that has not answered this and has some of its share left.
                let charged = self.servers.senders(at).find_map(|p| {
                    let sender = (p.source.ip(), interface);
                    let spent = self.queried_for.iter().filter(|&&q| q == sender).count();
                    (spent < MAX_QUERIES_PER_SENDER && !self.answered(host, qtype, p))
                        .then_some(sender)
                });
                let Some(sender) = charged else {
                    continue;
                };
                if self.queried_for.len() >= MAX_ADDRESS_QUERIES {
                    return out;
                }
                let links = self.engine.links_on(interface);
                let index = self.engine.add(host.clone(), qtype);
                out.extend(self.engine.send(index, &links, now));
                self.queried_for.push(sender);
            }
        }
        out
    }

    /// Whether the sender `by` has given an address of `host` of type `qtype`, or said it has none.
    fn answered(&self, host: &Name, qtype: Type, by: Provenance) -> bool {
        let by = |p: Provenance| p.source.ip() == by.source.ip() && p.interface == by.interface;
        let known = self.addresses.items.iter().enumerate().any(|(at, a)| {
            a.host == *host
                && a.ip.is_ipv4() == (qtype == Type::A)
                && self.addresses.senders(at).any(by)
        });
        known
            || self.negatives.items.iter().enumerate().any(|(at, n)| {
                n.name() == host && n.denies(qtype) && self.negatives.senders(at).any(by)
            })
    }

    /// Take in a datagram.
    ///
    /// # Errors
    /// [`Ignore`] says why the datagram was dropped.
    pub fn receive(&mut self, datagram: &Datagram<'_>, now: Duration) -> Result<Accepted, Ignore> {
        let inbound = self.engine.receive(datagram, now)?;
        Ok(inbound.deliver(|records, from| self.take(records, from)))
    }

    /// Take in the answer to a TCP query [`Resolve::receive`] asked for.
    ///
    /// # Errors
    /// [`Ignore`] says why the message was dropped.
    pub fn receive_tcp(
        &mut self,
        message: &[u8],
        peer: SocketAddr,
        interface: u32,
        now: Duration,
    ) -> Result<(), Ignore> {
        let inbound = self.engine.receive_tcp(message, peer, interface, now)?;
        inbound.deliver(|records, from| self.take(records, from));
        Ok(())
    }

    fn take(&mut self, records: &[Record], provenance: Provenance) {
        // SRV first, so that addresses anywhere in the same message find their target.
        for record in records {
            if record.name != self.name {
                continue;
            }
            let withdrawn = record.ttl.get() == 0;
            match &record.rdata {
                Rdata::Srv {
                    priority,
                    weight,
                    port,
                    target,
                } => {
                    let server = Server {
                        priority: *priority,
                        weight: *weight,
                        port: *port,
                        target: target.clone(),
                        provenance,
                    };
                    self.servers.update(server, withdrawn, |a, b| {
                        a.provenance.interface == b.provenance.interface
                            && (a.priority, a.weight, a.port) == (b.priority, b.weight, b.port)
                            && a.target == b.target
                    });
                }
                Rdata::Txt(strings) => {
                    let text = Text {
                        strings: strings.clone(),
                        provenance,
                    };
                    self.texts.update(text, withdrawn, |a, b| {
                        a.provenance.interface == b.provenance.interface && a.strings == b.strings
                    });
                }
                _ => {}
            }
        }
        for record in records {
            // A goodbye is read whatever it is for: the SRV record naming the host may be gone in the same message.
            let withdrawn = record.ttl.get() == 0;
            if let Some(negative) = Negative::read(record, provenance) {
                if withdrawn
                    || negative.name() == &self.name
                    || self.targets(&record.name, provenance.interface)
                {
                    negative.keep(&mut self.negatives);
                }
                continue;
            }
            let ip = match &record.rdata {
                Rdata::A(a) => IpAddr::V4(*a),
                Rdata::Aaaa(a) => IpAddr::V6(*a),
                _ => continue,
            };
            if !withdrawn && !self.targets(&record.name, provenance.interface) {
                continue;
            }
            let address = Address {
                host: record.name.clone(),
                ip,
                provenance,
            };
            self.addresses.update(address, withdrawn, |a, b| {
                a.provenance.interface == b.provenance.interface && a.ip == b.ip && a.host == b.host
            });
        }
    }

    /// Whether an SRV record on `interface` names `host` as its target.
    fn targets(&self, host: &Name, interface: u32) -> bool {
        let mut servers = self.servers.items.iter();
        servers.any(|s| s.provenance.interface == interface && s.target == *host)
    }

    /// The SRV records, in the order they arrived; [`Resolve::ordered`] gives the order to try them in.
    #[must_use]
    pub fn servers(&self) -> &[Server] {
        &self.servers.items
    }

    /// The TXT records. None at all reads as one empty string (RFC 6763 6.1).
    #[must_use]
    pub fn texts(&self) -> &[Text] {
        &self.texts.items
    }

    /// The addresses of the target hosts.
    #[must_use]
    pub fn addresses(&self) -> &[Address] {
        &self.addresses.items
    }

    /// What NSEC records say the instance or a target host does not have.
    #[must_use]
    pub fn negatives(&self) -> &[Negative] {
        &self.negatives.items
    }

    /// How many records were left out because a list was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.servers
            .dropped
            .saturating_add(self.texts.dropped)
            .saturating_add(self.addresses.dropped)
            .saturating_add(self.negatives.dropped)
    }

    /// Whether every SRV record says the service is not available: there is one, and no target but the root
    /// (RFC 2782), on any interface.
    #[must_use]
    pub fn unavailable(&self) -> bool {
        let servers = &self.servers.items;
        !servers.is_empty() && servers.iter().all(|s| s.target.is_root())
    }

    /// The servers in the order to contact them (RFC 2782): by priority, lowest first, and within one priority drawn
    /// by weight. Records with the root as target are left out.
    ///
    /// `random` is given a sum of weights and returns a number chosen uniformly from 0 to that sum, both included; a
    /// larger one is read as the sum.
    pub fn ordered(&self, mut random: impl FnMut(u64) -> u64) -> Vec<&Server> {
        let mut servers: Vec<&Server> = self
            .servers
            .items
            .iter()
            .filter(|s| !s.target.is_root())
            .collect();
        // Weight 0 goes to the front of the list being drawn from.
        servers.sort_by_key(|s| (s.priority, s.weight != 0));
        let mut ordered = Vec::with_capacity(servers.len());
        for group in servers.chunk_by(|a, b| a.priority == b.priority) {
            let weights: Vec<u16> = group.iter().map(|s| s.weight).collect();
            let drawn = draw(&weights, &mut random);
            ordered.extend(drawn.into_iter().filter_map(|at| group.get(at).copied()));
        }
        ordered
    }
}

/// The order in which the entries of one priority are drawn, as positions in `weights` (RFC 2782, "Weight"): the
/// first of those left whose running sum of weights reaches the number drawn. A Fenwick tree of the weights left finds
/// it without walking the list, which a large group would make quadratic.
fn draw(weights: &[u16], random: &mut impl FnMut(u64) -> u64) -> Vec<usize> {
    // `tree[n - 1]` sums the weights of the positions from `n` less its lowest set bit up to `n`, counted from 1.
    let mut tree: Vec<u64> = weights.iter().map(|&w| u64::from(w)).collect();
    for n in 1..=tree.len() {
        let above = n + (n & n.wrapping_neg());
        let value = tree.get(n - 1).copied().unwrap_or(0);
        if let Some(slot) = tree.get_mut(above - 1) {
            *slot += value;
        }
    }
    let mut sum: u64 = weights.iter().map(|&w| u64::from(w)).sum();
    let mut taken = vec![false; weights.len()];
    let mut first = 0;
    let mut order = Vec::with_capacity(weights.len());
    for _ in weights {
        while taken.get(first) == Some(&true) {
            first += 1;
        }
        let chosen = random(sum).min(sum);
        let at = if chosen == 0 {
            // Every running sum reaches 0.
            first
        } else {
            // The longest prefix that sums to less than `chosen`: the position after it is the one.
            let (mut at, mut rest) = (0, chosen);
            let mut step = tree.len().checked_ilog2().map_or(0, |bit| 1 << bit);
            while step != 0 {
                if let Some(&part) = tree.get(at + step - 1) {
                    if part < rest {
                        at += step;
                        rest -= part;
                    }
                }
                step /= 2;
            }
            at
        };
        let weight = u64::from(weights.get(at).copied().unwrap_or(0));
        if let Some(slot) = taken.get_mut(at) {
            *slot = true;
        }
        sum -= weight;
        let mut n = at + 1;
        while let Some(slot) = tree.get_mut(n - 1) {
            *slot -= weight;
            n += n & n.wrapping_neg();
        }
        order.push(at);
    }
    order
}

sourced!(Instance, Server, Text, Address, FoundType);

/// A service type found by enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundType {
    /// The first two labels of a PTR target.
    pub service: ServiceType,
    /// Where it came from.
    pub provenance: Provenance,
}

/// Service type enumeration: the types advertised in a domain (RFC 6763 9).
pub struct Types {
    engine: Engine,
    name: Name,
    found: Bounded<FoundType>,
}

impl Types {
    /// Prepare the PTR query for `_services._dns-sd._udp` in `domain`. Nothing is sent until [`Types::start`].
    ///
    /// # Errors
    /// [`Error::NotLinkLocal`] for a domain multicast DNS does not serve, [`Error::NotUtf8`] for a label that is not
    /// UTF-8, [`Error::Name`] for too long a name.
    pub fn new(domain: &Name, options: Options) -> Result<Self, Error> {
        let meta: [&[u8]; 3] = [b"_services", b"_dns-sd", b"_udp"];
        let name = Name::from_labels(meta.into_iter().chain(domain.labels()))?;
        engine::askable(&name)?;
        let mut engine = Engine::new(options);
        engine.add(name.clone(), Type::PTR);
        let found = Bounded::new(engine.max_results());
        Ok(Self {
            engine,
            name,
            found,
        })
    }

    /// The query for each link. Calling it again sends it again.
    pub fn start(&mut self, links: &[Link], now: Duration) -> Vec<Outgoing> {
        self.engine.send_all(links, now)
    }

    /// Take in a datagram.
    ///
    /// # Errors
    /// [`Ignore`] says why the datagram was dropped.
    pub fn receive(&mut self, datagram: &Datagram<'_>, now: Duration) -> Result<Accepted, Ignore> {
        let inbound = self.engine.receive(datagram, now)?;
        Ok(inbound.deliver(|records, from| self.take(records, from)))
    }

    /// Take in the answer to a TCP query [`Types::receive`] asked for.
    ///
    /// # Errors
    /// [`Ignore`] says why the message was dropped.
    pub fn receive_tcp(
        &mut self,
        message: &[u8],
        peer: SocketAddr,
        interface: u32,
        now: Duration,
    ) -> Result<(), Ignore> {
        let inbound = self.engine.receive_tcp(message, peer, interface, now)?;
        inbound.deliver(|records, from| self.take(records, from));
        Ok(())
    }

    fn take(&mut self, records: &[Record], provenance: Provenance) {
        for record in records {
            let Rdata::Ptr(target) = &record.rdata else {
                continue;
            };
            if record.name != self.name {
                continue;
            }
            let Some(service) = ServiceType::first_two(target) else {
                continue;
            };
            let found = FoundType {
                service,
                provenance,
            };
            self.found.update(found, record.ttl.get() == 0, |a, b| {
                a.provenance.interface == b.provenance.interface && a.service == b.service
            });
        }
    }

    /// The service types, each once for each interface.
    #[must_use]
    pub fn types(&self) -> &[FoundType] {
        &self.found.items
    }

    /// How many were left out because the list was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.found.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::draw;

    /// The same draw, walking the list.
    fn walked(weights: &[u16], random: &mut impl FnMut(u64) -> u64) -> Vec<usize> {
        let mut left: Vec<usize> = (0..weights.len()).collect();
        let mut order = Vec::new();
        while !left.is_empty() {
            let chosen = {
                let sum = left.iter().map(|&at| u64::from(weights[at])).sum();
                random(sum).min(sum)
            };
            let mut running = 0;
            let reaches = |&at: &usize| {
                running += u64::from(weights[at]);
                running >= chosen
            };
            let at = left.iter().position(reaches).unwrap_or(0);
            order.push(left.remove(at));
        }
        order
    }

    #[test]
    fn the_draw_is_that_of_a_walk_along_the_list() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..3000 {
            let len = next() % 20;
            let weights: Vec<u16> = (0..len).map(|_| (next() % 4) as u16).collect();
            let seed = next();
            // Both ends of the range come up as often as the middle.
            let pick = |mut n: u64| {
                move |sum: u64| {
                    n = n.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                    [0, sum, (n >> 33) % (sum + 1)][(n >> 61) as usize % 3]
                }
            };
            assert_eq!(
                draw(&weights, &mut pick(seed)),
                walked(&weights, &mut pick(seed)),
                "{weights:?}"
            );
        }
    }

    #[test]
    fn a_large_group_is_drawn_without_walking_it() {
        // Drawing the last of what is left every time is the longest walk: at this size a walk takes hours, so a
        // quadratic draw shows as a test that does not end.
        let weights = vec![1; 1_000_000];
        let order = draw(&weights, &mut |sum| sum);
        assert!(order.iter().rev().enumerate().all(|(a, &b)| a == b));
    }
}
