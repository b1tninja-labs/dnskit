//! Continuous querying (RFC 6762 5.2) with known-answer suppression (7.1, 7.2) over the record cache.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::Duration;

use super::cache::{Cache, Heard, shared};
use super::engine::{self, check_header};
use super::{
    Datagram, Error, Family, GROUP_V4, GROUP_V6, Ignore, Link, MAX_DATAGRAM, Outgoing, PORT,
    Prefix, Protocol, Provenance, SourcePort, Transport, record_class,
};
use crate::wire::{Class, EncodeOptions, Header, Message, Name, Question, Record, Ttl, Type};

/// The least time between two queries of one question, and the first interval of the series (RFC 6762 5.2).
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// The least a cap on the interval may be (RFC 6762 5.2).
const MIN_CAP: Duration = Duration::from_secs(60 * 60);
/// The delay of the first query is this and up to `DELAY_SPREAD` milliseconds more (RFC 6762 5.2).
const DELAY: u64 = 20;
const DELAY_SPREAD: u64 = 100;
/// The random part added to each maintenance time, in thousandths of the record's life (RFC 6762 5.2).
const JITTER: u64 = 20;
/// The top bit of a question's class: a unicast reply is wanted (RFC 6762 5.4).
const UNICAST: u16 = 0x8000;
/// The most messages one query and its known answers take.
const MAX_PACKETS: usize = 16;
/// The smallest and largest sizes [`ContinuousOptions::max_payload`] is read as.
const PAYLOAD: (usize, usize) = (512, MAX_DATAGRAM - 48);

/// The choices a [`Continuous`] querier takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContinuousOptions {
    /// Ask for a unicast reply in the first query of each question (RFC 6762 5.4). For questions asked on waking or
    /// when an interface comes up, and only where this is the one program on the machine that listens on port 5353
    /// (15.1).
    pub unicast_first: bool,
    /// How long after such a query a unicast reply to it is taken (RFC 6762 6).
    pub reply_window: Duration,
    /// The longest interval between two queries of the series. Under 60 minutes is read as 60 minutes.
    pub max_interval: Duration,
    /// The most records cached, all questions together.
    pub max_records: usize,
    /// The longest a record is kept, whatever its TTL says (RFC 2181 8). The default is the 75 minutes RFC 6762 10
    /// recommends for the longest-lived records.
    pub max_ttl: Duration,
    /// The longest query in octets before its known answers go on in further messages: the interface's MTU less the
    /// IP and UDP headers. Read as at least 512.
    pub max_payload: usize,
}

impl Default for ContinuousOptions {
    fn default() -> Self {
        Self {
            unicast_first: false,
            reply_window: Duration::from_secs(2),
            max_interval: MIN_CAP,
            max_records: 256,
            max_ttl: Duration::from_secs(75 * 60),
            max_payload: 1440,
        }
    }
}

/// A record in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cached {
    /// The record: class IN, and as its TTL the whole seconds it has left.
    pub record: Record,
    /// The first sender of it that still holds it.
    pub provenance: Provenance,
    /// When it goes unless said again, on the caller's clock.
    pub expires: Duration,
    /// Whether it was last sent with the cache-flush bit, as a record one host owns (RFC 6762 10.2).
    pub cache_flush: bool,
}

/// A question being watched on one link: each link has its own series of queries.
struct Watch {
    name: Name,
    qtype: Type,
    link: Link,
    /// When the next query of the series is due.
    next: Duration,
    /// The interval of the series, zero before its second query.
    interval: Duration,
    /// The last query of the series.
    series: Option<Duration>,
    /// The last query of any kind.
    sent: Option<Duration>,
    /// When the query that asked for unicast replies went.
    unicast: Option<Duration>,
    /// The random part of the maintenance times, in thousandths.
    jitter: u32,
    /// Its interface was forgotten, so that watching it again starts it over.
    forgotten: bool,
}

/// Continuous querying (RFC 6762 5.2): the questions watched, the queries due for them and the records heard.
///
/// Make one, [`watch`](Self::watch) the names of interest, send what [`poll`](Self::poll) returns from port 5353, give
/// every datagram that arrives to [`receive`](Self::receive), and call `poll` again at
/// [`next_deadline`](Self::next_deadline). All times are on one clock of the caller's, and `random` is given a number
/// and returns one chosen uniformly from 0 to it, both included (a larger one is read as that number).
///
/// - Each link a question is watched on has its own series: the first query goes 20 to 120 ms after the question is
///   first watched on that link, or watched on it again after [`forget_interface`](Self::forget_interface); the next a
///   second later, and each interval after at least twice the one before, up to
///   [`ContinuousOptions::max_interval`].
/// - Once an answer for a name and type has come with the cache-flush bit on an interface, the series of its links
///   pause, since no other host is expected to answer (5.2). They resume when no such record is left.
/// - A cached record is asked for again at 80, 85, 90 and 95 percent of its life, up to 2 percent later, on the links
///   of the interface it was heard on. No question is asked twice within a second on a link.
/// - Each query lists what is cached with at least half its life left (7.1).
///
/// Queries of other hosts are not read: there is no duplicate question suppression (7.3) and no passive observation of
/// failures (10.5). There is no way to have one record reconfirmed (10.4). See the [module documentation](super) for
/// what a host on the link can do.
pub struct Continuous {
    options: ContinuousOptions,
    watches: Vec<Watch>,
    cache: Cache,
}

fn draw(random: &mut impl FnMut(u64) -> u64, most: u64) -> u64 {
    random(most).min(most)
}

fn covers(watch: &Watch, record: &Record, interface: u32) -> bool {
    watch.name == record.name
        && (watch.qtype == Type::ANY
            || watch.qtype == record.rtype()
            || record.rtype() == Type::CNAME && watch.qtype != Type::CNAME)
        && watch.link.interface == interface
}

/// The records of `watch` in the cache.
fn cached<'a>(cache: &'a Cache, watch: &'a Watch) -> impl Iterator<Item = u64> + 'a {
    cache.answers(&watch.name, watch.qtype, watch.link.interface)
}

/// Whether a unique answer is in hand on the interface asked, so that no other is expected (RFC 6762 5.2).
fn settled(cache: &Cache, watch: &Watch) -> bool {
    watch.series.is_some()
        && watch.qtype != Type::ANY
        && !shared(&watch.name, watch.qtype)
        && cached(cache, watch)
            .filter_map(|id| cache.get(id))
            .any(|e| e.unique && e.record.rtype() == watch.qtype)
}

/// When `watch` next has something to send.
fn due(cache: &Cache, watch: &Watch) -> Option<Duration> {
    let series = (!settled(cache, watch)).then_some(watch.next);
    // Nothing goes before the first query of the series, whatever is already cached.
    let maintenance = watch.series.and_then(|_| {
        cached(cache, watch)
            .filter_map(|id| cache.get(id)?.maintenance(watch.jitter, watch.link.family))
            .min()
    });
    let at = series.into_iter().chain(maintenance).min()?;
    Some(watch.sent.map_or(at, |sent| at.max(sent + MIN_INTERVAL)))
}

/// The answers of `watch` on `interface` worth listing (RFC 6762 7.1): at least half their life left, the TTL what is
/// left, the cache-flush bit clear (10.2).
fn known(cache: &Cache, watch: &Watch, interface: u32, now: Duration) -> Vec<Record> {
    let mut known: Vec<(usize, Record)> = cache
        .answers(&watch.name, watch.qtype, interface)
        .filter_map(|id| {
            let entry = cache.get(id)?;
            let (left, life) = entry.remaining(now)?;
            let secs = u32::try_from(left.as_secs()).unwrap_or(Ttl::MAX);
            if left * 2 < life || secs == 0 {
                return None;
            }
            let mut record = entry.record.clone();
            record.ttl = Ttl::from_wire(secs);
            let alone = Message {
                answers: vec![record.clone()],
                ..Message::default()
            };
            let size = alone.encode(&EncodeOptions::default()).ok()?.bytes.len();
            (size <= PAYLOAD.1).then_some((size, record))
        })
        .collect();
    // The smallest first: where the list is cut, the fewest records are left out.
    known.sort_by_key(|&(size, _)| size);
    known.into_iter().map(|(_, record)| record).collect()
}

/// The query for `question` and the messages its known answers go on in (RFC 6762 7.2).
fn packets(question: &Question, known: &[Record], limit: usize) -> Vec<Vec<u8>> {
    let options = EncodeOptions {
        max_size: Some(limit),
        ..EncodeOptions::default()
    };
    let mut packets = Vec::new();
    let mut at = 0;
    while packets.is_empty() || (at < known.len() && packets.len() < MAX_PACKETS) {
        let first = packets.is_empty();
        // No more records than could fit.
        let end = known.len().min(at + limit / 11 + 1);
        let mut message = Message {
            header: Header::default(),
            questions: if first {
                vec![question.clone()]
            } else {
                Vec::new()
            },
            answers: known.get(at..end).unwrap_or_default().to_vec(),
            ..Message::default()
        };
        let Ok(mut encoded) = message.encode(&options) else {
            break;
        };
        if encoded.answers == 0 && !first {
            // One record larger than a packet goes alone, to be fragmented (RFC 6762 17).
            message.answers.truncate(1);
            let Ok(alone) = message.encode(&EncodeOptions::default()) else {
                break;
            };
            encoded = alone;
        }
        at += encoded.answers;
        packets.push(encoded.bytes);
    }
    let last = packets.len().saturating_sub(1);
    for packet in packets.iter_mut().take(last) {
        // TC: more known answers follow.
        if let Some(flags) = packet.get_mut(2) {
            *flags |= 0x02;
        }
    }
    packets
}

impl Continuous {
    /// A querier watching nothing.
    #[must_use]
    pub fn new(options: ContinuousOptions) -> Self {
        Self {
            cache: Cache::new(options.max_records),
            options,
            watches: Vec::new(),
        }
    }

    /// Watch `name` and `qtype` on `links`. Nothing is returned here: the first query is due 20 to 120 ms from `now`.
    /// Watching the same again adds the links it was not watched on, and starts over those whose interface was
    /// forgotten since; the first query of each is due 20 to 120 ms from `now`, but not within a second of the last one
    /// sent on that link.
    ///
    /// # Errors
    /// [`Error::NotLinkLocal`] for a name multicast DNS does not serve, [`Error::NotUtf8`] for a label that is not
    /// UTF-8, [`Error::InvalidQtype`] for 0, OPT, TKEY, TSIG, IXFR and AXFR.
    // The name is taken by value in the public signature; each link added keeps a copy.
    #[allow(clippy::needless_pass_by_value)]
    pub fn watch(
        &mut self,
        name: Name,
        qtype: Type,
        links: &[Link],
        now: Duration,
        mut random: impl FnMut(u64) -> u64,
    ) -> Result<(), Error> {
        engine::askable(&name)?;
        if matches!(qtype.0, 0 | 41 | 249..=252) {
            return Err(Error::InvalidQtype(qtype));
        }
        for &link in links {
            let have = self
                .watches
                .iter()
                .position(|w| w.qtype == qtype && w.link == link && w.name == name);
            if have.is_some_and(|at| !self.watches[at].forgotten) {
                continue;
            }
            let delay = DELAY + draw(&mut random, DELAY_SPREAD);
            let watch = Watch {
                name: name.clone(),
                qtype,
                link,
                next: now + Duration::from_millis(delay),
                interval: Duration::ZERO,
                series: None,
                sent: have.and_then(|at| self.watches[at].sent),
                unicast: None,
                jitter: u32::try_from(draw(&mut random, JITTER)).unwrap_or(0),
                forgotten: false,
            };
            match have {
                Some(at) => self.watches[at] = watch,
                None => self.watches.push(watch),
            }
        }
        Ok(())
    }

    /// Stop watching, and drop the records no other question wants. False if it was not watched.
    pub fn unwatch(&mut self, name: &Name, qtype: Type) -> bool {
        let before = self.watches.len();
        self.watches.retain(|w| w.qtype != qtype || w.name != *name);
        let watches = &self.watches;
        self.cache
            .retain(|record, interface| watches.iter().any(|w| covers(w, record, interface)));
        before != self.watches.len()
    }

    /// Drop every record heard on `interface`, as when its cable is pulled (RFC 6762 10.3). Its links stay watched;
    /// [watch](Self::watch) them again when it is back, so that they are asked at once.
    pub fn forget_interface(&mut self, interface: u32) {
        for watch in &mut self.watches {
            watch.forgotten |= watch.link.interface == interface;
        }
        self.cache.retain(|_, on| on != interface);
    }

    /// The queries due at `now`. The messages of one query are in a row and are to be sent in that order with nothing
    /// between them.
    pub fn poll(&mut self, now: Duration, mut random: impl FnMut(u64) -> u64) -> Vec<Outgoing> {
        self.cache.expire(now);
        let limit = self.options.max_payload.clamp(PAYLOAD.0, PAYLOAD.1);
        let cap = self.options.max_interval.max(MIN_CAP);
        let mut out = Vec::new();
        for watch in &mut self.watches {
            if due(&self.cache, watch).is_none_or(|at| at > now) {
                continue;
            }
            let series = !settled(&self.cache, watch) && watch.next <= now;
            let unicast = self.options.unicast_first && watch.series.is_none();
            let question = Question {
                name: watch.name.clone(),
                qtype: watch.qtype,
                qclass: Class(Class::IN.0 | if unicast { UNICAST } else { 0 }),
            };
            let link = watch.link;
            let destination = match link.family {
                Family::V4 => SocketAddr::new(GROUP_V4.into(), PORT),
                Family::V6 => SocketAddrV6::new(GROUP_V6, PORT, 0, link.interface).into(),
            };
            let known = known(&self.cache, watch, link.interface, now);
            out.extend(
                packets(&question, &known, limit)
                    .into_iter()
                    .map(|payload| Outgoing {
                        payload,
                        destination,
                        interface: link.interface,
                        transport: Transport::Udp,
                        source_port: SourcePort::Mdns,
                    }),
            );
            let asked: Vec<u64> = cached(&self.cache, watch).collect();
            for id in asked {
                if let Some(entry) = self.cache.get_mut(id) {
                    entry.asked(watch.jitter, watch.link.family, now);
                }
            }
            if series {
                watch.interval = match watch.series {
                    None => MIN_INTERVAL,
                    Some(last) => (watch.interval.max(now.saturating_sub(last)) * 2).min(cap),
                };
                watch.next = now + watch.interval;
                watch.series = Some(now);
            }
            watch.sent = Some(now);
            watch.unicast = unicast.then_some(now).or(watch.unicast);
            watch.jitter = u32::try_from(draw(&mut random, JITTER)).unwrap_or(0);
        }
        out
    }

    /// When [`poll`](Self::poll) next has something to do: a query to send or a record that runs out. `None` when
    /// nothing is watched and nothing cached.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Duration> {
        self.watches
            .iter()
            .filter_map(|w| due(&self.cache, w))
            .chain(self.cache.iter().map(super::cache::Entry::expires))
            .min()
    }

    /// The records that have not run out at `now`, in the order first heard of. Each is listed once for each
    /// interface.
    pub fn records(&self, now: Duration) -> impl Iterator<Item = Cached> + '_ {
        self.cache.iter().filter_map(move |entry| {
            let expires = entry.expires();
            let provenance = entry.provenance_at(now)?;
            let mut record = entry.record.clone();
            let left = expires.saturating_sub(now).as_secs();
            record.ttl = Ttl::from_wire(u32::try_from(left).unwrap_or(Ttl::MAX));
            Some(Cached {
                record,
                provenance,
                expires,
                cache_flush: entry.unique,
            })
        })
    }

    /// How many records were left out because the cache was full.
    #[must_use]
    pub fn dropped(&self) -> usize {
        self.cache.dropped
    }

    /// Take in a datagram that arrived on port 5353.
    ///
    /// A response sent to the group is read whatever it answers, and the records watched are kept. A unicast response
    /// is taken only from an on-link source, and only for the questions that asked for one within
    /// [`ContinuousOptions::reply_window`].
    ///
    /// # Errors
    /// [`Ignore`] says why the datagram was dropped.
    pub fn receive(&mut self, datagram: &Datagram<'_>, now: Duration) -> Result<(), Ignore> {
        if self.watches.is_empty() {
            return Err(Ignore::NotStarted);
        }
        if datagram.payload.len() > MAX_DATAGRAM {
            return Err(Ignore::TooLarge);
        }
        if datagram.source.port() != PORT {
            return Err(Ignore::SourcePort);
        }
        let to_group = to_group(
            datagram.destination.ip(),
            datagram.source.ip(),
            datagram.on_link,
        )?;
        if datagram.destination.port() != PORT {
            return Err(Ignore::Unsolicited);
        }
        check_header(datagram.payload)?;
        let interface = datagram.interface;
        let window = self.options.reply_window;
        let via = engine::family(datagram.source.ip());
        // The questions a record of this message may answer.
        let open: Vec<&Watch> = self
            .watches
            .iter()
            .filter(|w| w.link.interface == interface)
            .filter(|w| {
                to_group
                    || w.unicast
                        .is_some_and(|at| now.saturating_sub(at) <= window && w.link.family == via)
            })
            .collect();
        if open.is_empty() {
            return Err(Ignore::Unsolicited);
        }
        let message = engine::decode(datagram.payload)?;
        let provenance = Provenance {
            protocol: Protocol::Mdns,
            source: datagram.source,
            interface,
        };
        let wanted = |r: &Record| open.iter().any(|w| covers(w, r, interface));
        let max_ttl = self.options.max_ttl;
        let heard = |record: &Record| {
            let (class, flush) = record_class(record);
            let mut record = record.clone();
            record.class = class;
            if class != Class::IN || record.rtype() == Type::OPT || !wanted(&record) {
                return None;
            }
            // A TTL with the top bit set is read as zero (RFC 2181 8).
            let ttl = if record.ttl.is_valid() {
                Duration::from_secs(record.ttl.get().into()).min(max_ttl)
            } else {
                Duration::ZERO
            };
            Some(Heard {
                record,
                flush,
                ttl,
                provenance,
            })
        };
        // A unicast reply has to answer what was asked; one that only brings other things along does not.
        if !to_group && message.answers.iter().all(|r| heard(r).is_none()) {
            return Err(Ignore::Unsolicited);
        }
        let records: Vec<Heard> = message
            .answers
            .iter()
            .chain(&message.additional)
            .filter_map(heard)
            .collect();
        self.cache.expire(now);
        self.cache.hear(records, now);
        Ok(())
    }
}

/// Whether the message was sent to the multicast DNS group; refused if it was sent to another group or to broadcast,
/// or to a unicast address from a source that is not on-link (RFC 6762 11).
fn to_group(destination: IpAddr, source: IpAddr, on_link: &[Prefix]) -> Result<bool, Ignore> {
    let destination = destination.to_canonical();
    if destination == IpAddr::V4(GROUP_V4) || destination == IpAddr::V6(GROUP_V6) {
        return Ok(true);
    }
    let broadcast = matches!(destination, IpAddr::V4(a) if a.is_broadcast());
    if destination.is_multicast() || broadcast {
        Err(Ignore::Destination)
    } else if on_link.iter().any(|p| p.contains(source)) {
        Ok(false)
    } else {
        Err(Ignore::OffLink)
    }
}
