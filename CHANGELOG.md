# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- DNSSEC validation is now part of the library: the unpublished crate `dnskit-dnssec` is gone and its code is
  `dnskit::dnssec`, behind the `dnssec` cargo feature, off by default (D22). Depend on `dnskit` with that feature and
  write `dnskit::dnssec::` where you wrote `dnskit_dnssec::`. It takes `cryptokit` 0.2.0 from crates.io, an optional
  dependency, in place of a git revision; without the feature `dnskit` has no dependency. The validator's behaviour is
  unchanged. The `validate` example and the live interoperability test moved to `dnskit-tls`
  (`cargo run -p dnskit-tls --features dnssec --example validate`). The entries below use the new name.
- `dnskit-tls` (not published) takes `tlskit`, `tlskit-io` and `tlskit-pki` 0.2.0 from crates.io, up from 0.1.0. That
  release holds fixes to the TLS client: a server's repeated `HelloRequest` no longer makes it queue output without end,
  and an ALPN protocol that was not offered ends the handshake. It also reads RSASSA-PSS keys, so the pin check now
  refuses a signature scheme that the key's type does not allow (`rsa_pss_rsae_*` with such a key).

### Added
- Delegation below a zone's top, off unless asked for: `ZoneBuilder::enable_delegation`. An NS set below the apex is
  then a zone cut, address records at or below it are glue, and the responder refers: AA clear, the NS set in
  authority, glue in additional, TC when glue for a name server below the cut does not fit (RFC 9471). DS at a cut is
  answered by the parent. `Zone::delegation_enabled` and `Zone::delegation_for` say what a zone does with a name.
  Zone transfer, NOTIFY, UPDATE and signing are not built.
- **Breaking:** `zone::Lookup` has a new variant, `Referral { zone, cut }`, and `zone::ZoneErrorKind` has
  `DataAtDelegation`, `DataBelowDelegation`, `DsNotAtDelegation`, `WildcardDelegation` and `ReferralTooLarge`. A
  `match` on either needs the new arms.
- With delegation enabled on a zone, `ZoneSet::find_zone` and `lookup` consult a zone loaded below it only when one of
  its cuts covers that zone's origin. Sets without delegation behave as before.
- `ZoneSet::replace` and `ZoneSet::remove`, and `Responder::zones_mut`. A clone of a `ZoneSet` shares its zones, so
  swapping one zone in a copy of a `Responder` copies none of the others.
- `zone::text::parse_with`, which loads text into a builder the caller configures, so a zone from text can have
  wildcards.

- `dnskit` has two cargo features, `mdns` and `llmnr`, both off by default. With `mdns`, `dnssd_txt` reads DNS-SD TXT
  strings as keys and values, and the crate has a lenient message decoding for the `mdns` code (a zero-length
  TXT record, and compressed names in NSEC, DNAME and KX). `Message::decode` is the same with the features on or off.
- `dnskit`: LLMNR querying (RFC 4795), in the module `llmnr` behind the `llmnr` cargo feature, off by default.
  Sans-I/O and query only: no responder, nothing sent until the caller starts a lookup, and a conflict query only when
  the caller asks for one.
- `dnskit::mdns::Continuous` (feature `mdns`): continuous querying (RFC 6762 5.2) from port 5353, known-answer
  suppression (7.1, 7.2) and a bounded record cache with TTL expiry, maintenance queries, goodbyes (10.1) and the
  cache-flush bit (10.2). Sans-I/O: `watch`, `poll`, `next_deadline`, `receive`, `records`. `SourcePort::Mdns` marks a
  query that must leave from port 5353. Each link a question is watched on has its own series of queries, started when
  it is first watched there, or watched again after `forget_interface`.
- The `mdns` feature of `dnskit`, off by default: `dnskit::mdns`, the querying side of multicast DNS (RFC 6762) and
  DNS-based service discovery (RFC 6763), sans-I/O. One-shot queries (`OneShot`), browsing (`Browse`), instance
  resolution (`Resolve`) and service type enumeration (`Types`), with the source and destination checks, bounded
  results, each result's origin and the NSEC negative answers of `OneShot` and `Resolve`. No responder. What one
  host can do to another's answers is bounded: a goodbye takes back only what its own sender said, and full result
  lists, address queries and TCP retries are shared out between senders. A record with more senders than are remembered is not removed by goodbyes, and what a list took in its first
  half is never evicted. `OneShot` follows CNAME records, and names
  that are not UTF-8 are not asked.
- `dnskit::dnssec` has a registry check, `tests/dnssec_iana_registry.rs`: algorithm, digest, record type, DNSKEY
  flag and NSEC3 numbers against IANA's files. It skips, saying so, where a file is absent; `DNSKIT_IANA_DIR` points
  it elsewhere. The comparison of the built-in root anchors with `root-anchors.xml` is ignored unless asked for.
- A saved fuzz corpus with recorded verdicts for message decoding, TCP framing, the responder, the client parser, zone
  text and the validator, replayed by `cargo test`, and a long seeded run on demand (`docs/fuzzing.md`).
- `docs/dnssec-usage.md`: the DANE section reads the TLSA table per candidate base domain (RFC 7672 section 2.2.3: the
  unexpanded name is tried when the expanded one yields no Secure TLSA RRset; DANE does not apply only when no candidate
  does) and lists the preconditions and inherent limits: non-empty anchors, the clock, replay, Opt-Out, source checks
  and the UDP spoofing cost of a remembered Bogus.
- `dnskit::dnssec`: `DenialConfig::name_error_needs_wildcard_proof` (on by default), `prove_denial_for_response` and
  `ValidatorConfig::denial`. RFC 5155 section 8.4 has a validator of a name error verify the NSEC3 that covers the
  wildcard at the closest encloser; under an Opt-Out span the validator took a response without it as an Insecure no
  data answer whatever its response code. Now NXDOMAIN without the wildcard record is Bogus
  (`InvalidProof::NoWildcardDenial`), while the no data answer for an empty non-terminal below an insecure delegation
  (verified erratum 3441, sections 7.2.3 and 8.5) is still Insecure. The setting off restores the old reading.
- `dnskit-tls` (not published): `DotClient::exchange` and `DohClient::exchange` send a whole DNS message and return the
  reply as a `Reply { message, age }`, over the connection, pins, deadline and reuse of `resolve`, for a caller that
  makes its own queries, such as the DNSSEC validator. Nothing is padded; a reply that lacks QR or does not repeat
  the one question is passed over (DoT) or refused (DoH), except an error (RCODE other than NOERROR) with no question
  section. Over DoT the reply is the first
  message with the query's ID. Over DoH the query goes with ID 0 (RFC 8484 section 4.1) and the reply has the query's
  ID put back; TTLs are untouched and the `Age` is in `Reply::age` (RFC 8484 section 5.1), with `Reply::reduce_ttls`
  for what `resolve` does. Failures are an `ExchangeError`. `Pin::observe` connects and returns the pin of the key the
  server proves it holds, for trust on first use at a command line.
- `dnskit::dnssec`: the `validate` example and the live interoperability test (in `dnskit-tls`) carry the validator over
  `dnskit_tls::DohClient::exchange`, in place of a transport of their own built on `httpkit` and
  `tlskit`; `docs/dnssec-usage.md` has a section on running the validator over DoT or DoH.
- `dnskit::dnssec`: `Policy::ignore_sha1_ds_when_stronger`, on by default. RFC 4509 section 3 has validators SHOULD ignore
  SHA-1 DS RRs if SHA-256 DS RRs are present in the DS RRset; the rule was already applied and now it is a setting, so a
  caller that wants a SHA-1 DS to authenticate a key whose own SHA-256 DS is absent (a zone with two KSKs) turns it off.
- `dnskit::dnssec` tests: RSA signatures made with `cryptokit` and then tampered with (`tests/dnssec_rsa_tamper.rs`), and the
  audit's cases pinned (`tests/dnssec_signed_audit.rs`): wildcard owners and the RRSIG Labels field, the NSEC3 iteration
  count where a proof turns Insecure (above 50) and refused (above what the hash budget pays for), Opt-Out through the
  validator, anchors at the root and at a child, and a Unix clock that goes back over cached keys.
- `client::stub::StubResolver::resolve_raw` starts a `RawResolution`, a sibling of `Resolution` for a caller that
  validates DNSSEC itself: DO and CD in every query, no CNAME followed, and the accepted `Response` (RRSIG and authority
  records included, TTLs uncapped) handed over as a `RawAnswer` instead of an `Answer`. It shares the stub's servers,
  retries, TCP after truncation and failure cache, and refuses `TcpUse::Never`, a policy without an OPT record and a
  special-use name kept local (`RawError`).
- `wire::Name::canonical_cmp` compares in canonical DNS name order (RFC 4034 6.1), which the `Ord` of `Name` is not.
- `client::Query::checking_disabled` sets CD in a query (RFC 4035 3.2.2, RFC 6840 5.9), for a caller that validates
  DNSSEC itself.
- `dnskit::dnssec`: typed `Rrsig`, `Dnskey`, `Ds`, `Nsec`, `Nsec3` and `Nsec3Param` parsed from opaque
  RDATA; key tags (RFC 4034 appendix B with verified erratum 4552), DS digests of types 1, 2 and 4; the RRSIG validity
  interval with serial number arithmetic and a caller-supplied Unix time; the canonical form of RFC 4034 section 6 with
  RFC 6840 section 5.1; and `verify_rrset` for algorithms 8, 10, 13, 14, 15 and 16, with 5 and 7 behind
  `Policy::allow_sha1_signatures` (RFC 9905 section 2) and `Limits` against hostile RRsets. Offline: it needs no
  resolver and no clock.
- `dnskit::dnssec`: the chain of trust and the validator. `TrustAnchors` (DS or DNSKEY form) and
  `root_anchors()`, the IANA root key signing keys 20326 and 38696 taken from `root-anchors.xml` on 2026-12-19 and
  replaceable; `validate_dnskey_set`, which authenticates a DNSKEY RRset by a DS set or an anchor, with every DS, every
  signature and colliding key tags tried within the limits; `ZoneStatus` and the typed `BogusReason`,
  `InsecureReason` and `IndeterminateReason`; `Validator` and `Validation`, a sans-I/O state machine with the
  step/receive shape of `Resolution` that climbs from a signature to an anchor and walks down from an anchor for
  unsigned answers, checks wildcard expansions and CNAME chains (each link in its own zone, the weakest result), caches
  validated zones and delegations bounded and capped by TTL, budgets queries and verifications across the whole
  validation, and remembers failures for 5 seconds doubling to 5 minutes (RFC 9520). Negative answers, unsigned
  answers under an insecure delegation and wildcard answers are proved with `dnskit::dnssec::denial` (below). A DNAME is
  validated like any RRset in its zone; the CNAME synthesised from it is never signed and is accepted only if it is
  exactly what the DNAME implies (owner the queried name, target the name with the DNAME's target substituted, TTL
  zero or at most the DNAME's), else `BogusReason::DnameMismatch`. The owner of a DNAME is not redirected (RFC 6672 2.3);
  a substitution over 255 octets is `AnswerKind::YxDomain`, proved by the DNAME (RFC 6672 2.2); DNAME links count in the
  8-link limit and the result is the weakest link (RFC 6672 5.3.3). An ANY answer validates every RRset at the name
  and follows a DNAME above it (RFC 6840 4.2).
- `dnskit::dnssec::denial`: the proof logic of authenticated denial of existence over NSEC and NSEC3 records the caller
  has verified. `prove_denial` decides, from the records and not from the response code, a name error, no data (with the
  CNAME bit of RFC 6840 4.3), an empty non-terminal, a wildcard no data answer and compact denial (RFC 9824);
  `prove_no_ds` classifies a missing DS as an insecure delegation or no delegation (RFC 4035 5.2, RFC 6840 4.4);
  `prove_wildcard_answer` proves that a wildcard expansion had no closer name (RFC 4035 5.3.4, RFC 5155 8.8); and
  `select_denial_records` picks the records to verify. NSEC3: `nsec3_hash` and `base32hex_encode` (RFC 5155 5 with
  verified erratum 3544), the closest encloser proof (RFC 5155 8.3), and Opt-Out, which is never Secure
  (`Denial::OptOut`, RFC 5155 9.2, erratum 3441). The result is a typed `Denial` and `InvalidProof`. Work is bounded by
  `DenialConfig`: at most 16 records, 50 NSEC3 iterations (`Denial::IterationsTooHigh` is answered before anything is
  hashed, RFC 9276 3.2) and a SHA-1 budget per proof.
- `server::Config::any_hinfo_ttl` sets the TTL of the HINFO record synthesised for ANY (RFC 8482 4.2). The default,
  `None`, keeps the zone's negative TTL.
- `client::stub::Policy::ttl_cap` (default one week) caps the TTLs of an `Answer`: its records and `negative_ttl`.
  A reply TTL with the top bit set is read as a large number and capped (RFC 8767), not passed on as it came.
- `dnskit-tls` (not published) has a DNS over HTTPS client (RFC 8484), `DohClient` and the `dnskit-doh` binary: `POST`
  over HTTP/1.1 to a server authenticated by a pinned key, with the same padding, time limits and connection reuse as its
  DNS over TLS client, and TTLs reduced by the response's `Age`.
- `client::Query::authentic_data` and `Query::dnssec_ok` set AD and DO in a query. `dnskit` itself validates nothing; DNSSEC validation is in `dnskit::dnssec`.
- `wire::Rdata::Srv` and `wire::Rdata::Tlsa`, `wire::Type::SRV` and `wire::Type::TLSA`, and their zone-text forms. This
  breaks an exhaustive match on `Rdata`. Records of types 33 and 52 are no longer `Rdata::Unknown`: code matching that
  variant for them stops matching, the builder refuses it (`InvalidType`), and a message holding a malformed SRV or a
  TLSA under three octets no longer decodes.
- `client::stub`: a sans-I/O stub resolver with a configurable `Policy` (retries, timeouts, TCP, EDNS fallback, CNAME
  limit, special-use names, failure cache); `Policy::departures` lists what a policy does against an RFC.
- `client::Query::padding` adds the EDNS(0) Padding option (RFC 7830) so the query length is a multiple of the block,
  adding an OPT record if there is none.
- `client::SpecialUse`, `client::Negative` with `Response::negative`, and `wire::Name::from_presentation` with
  its error type `wire::PresentationError`, which reads the `\.` and `\DDD` escapes.
  Link-local reverse names count as `.local`.
- Example `resolve`: the stub resolver on real sockets.
- The responder adds the loaded A and AAAA records of SRV targets to the additional section (RFC 2782), as it does for
  NS and MX targets.
- A zone load warns when the origin has no NS records (`ZoneWarningKind::MissingApexNs`), and when an NS, MX or SRV target
  inside the zone is an alias (`TargetIsAlias`) or has no A or AAAA record (`TargetHasNoAddress`) (RFC 2181 sections
  6.1 and 10.3). Such zones still load, but `Zone::warnings` now returns more. `ZoneWarningKind` is exhaustive, so a
  `match` on it needs the three new arms, and the next release cannot be a patch release.

### Changed

- `dnskit::dnssec` docs: the Opt-Out rule for a name error (`name_error_needs_wildcard_proof`) is chosen by the
  unauthenticated response code, so it conforms an honest NXDOMAIN to RFC 5155 section 8.4 and stops no active
  resolver, which can answer NOERROR for the erratum 3441 reading (Insecure, never Secure). `VerifiedDenial::rcode_hint`
  is no longer described as never the basis of a decision. The default stays.
- `dnskit::dnssec`: `Validated::ttl_cap` of an Insecure answer is also bounded by the proof that makes it Insecure (the
  DS answers on the way down from the anchor), not only by the TTLs of the unsigned records, which the resolver chooses.
  An unsigned `www` under a signed parent with a record TTL of 4000000 had a cap of 4000000.
- `dnskit::dnssec` docs: `docs/dnssec-design.md` said an NSEC3 count above the local limit whose proof holds is Insecure;
  the code is Insecure only while the proof fits the hash budget (16384 SHA-1 calls), so a name error is Bogus from 5461
  iterations (three names at 5462 calls each) and a wildcard answer from 16384. The text and `DenialConfig::hash_budget`
  now say so (RFC 9276 section 3.2 allows SERVFAIL). The budget is unchanged: RFC 5155 section 10.3 caps a count at
  2500, and a budget that scaled with the count would let the zone's signer set the work.
- `dnskit::dnssec` docs: a validation that stops at its own limit (queries, verifications, CNAME links) is remembered as a
  failure for 5 seconds, doubling to 300 (RFC 9520 sections 3.2 and 3.4), and a retry after that goes on from the keys the
  failed attempt cached. This was how it behaved; it is now documented and pinned (`tests/dnssec_signed_limit_memory.rs`).
- `dnskit::dnssec`: `Limits::min_rsa_bits` defaults to 1024 bits. RFC 5702 section 2.1 still allows 512, and a caller who validates such a zone sets the field to 512; the default is local policy for safety, kept in `Policy`.
- `server::Config::udp_cap` is limited to `server::MAX_UDP_PAYLOAD` (65507, an IPv4 UDP datagram's 65535 octets less the
  UDP and IP headers). A larger value used to be advertised in the OPT and used as the limit, giving replies no socket
  can send.
- `dnskit_tls::Pin::parse` refuses base64 that is not canonical: a last character with either unused low bit set. No digest
  encodes to such text, so the pin could only have failed with `PinMismatch` at connect time.
- `EdnsFallback::OnFormErrOrTimeout` drops the OPT only after an unanswered send over UDP. A timeout over TCP no longer
  counts against EDNS, and its documentation no longer says RFC 6891 section 6.2.2 permits dropping on silence.
- A zone holds at most `zone::MAX_NODES` (131072) names, empty non-terminals included; more is refused with
  `ZoneErrorKind::TooManyNodes`. Loading deep owners no longer walks every ancestor of every owner.
  The owner an error names when the cap is passed in the empty-non-terminal walk can differ from before, and the stored
  case of an empty non-terminal is unspecified (`Node::name`).
- Breaking since 0.1.0: `zone::text::TextErrorKind` has the new variants `RefusedType`, `BadHex`,
  `GenericLengthMismatch`, `GenericTooLong` and `BadRdata`, and `zone::ZoneErrorKind` has `RrsetTooLarge`,
  `BadRdata` and `TooManyNodes`. A `match` on either needs new arms.
- `ZoneBuilder` refuses an empty TXT, a TXT string over 255 octets and `Rdata::Names` with the wrong number of names,
  which 0.1.0 accepted. The error it reports for these is `BadRdata`, which says what is wrong.
- On UDP, additional records that the amplification cap has no room for are left out, as records that do not fit the
  size limit already were. Before, the whole reply became an empty one with TC set.
- The names inside RP, AFSDB, RT, SIG, PX, NXT, NAPTR and SRV RDATA are decompressed on receipt (RFC 3597 section 4),
  so what is held may differ from the wire (the `Rdata::Unknown` octets, or the SRV target, which is typed: see Added)
  and decoding then encoding is no longer byte-exact for them. A record whose RDATA would pass 65535 octets once
  written out (possible only for SIG and NXT, in a buffer longer than a transport delivers) is a decode error,
  `RdataTooLong`.
  A message holding malformed RDATA of these types no longer decodes. Opaque RDATA holding a compression pointer, or not
  matching its type's layout, is refused by `Message::encode` and by `ZoneBuilder` (`InvalidType`).
- `client::PendingSet::insert` returns `SetFull::Duplicate` for an ID already in flight on the same TCP connection,
  whatever its question (RFC 7766 section 6.2.1). A caller that pipelines must choose another ID.
- Zones no longer load MD (3) or MF (4) records, which RFC 1123 section 6.1.3.6 forbids, or DNAME (39), which the
  responder would have served without substituting it (RFC 6672).

### Fixed

- `dnskit::dnssec`: a `Validated` with a `ttl_cap` of 0 (a record TTL of all ones with no trust anchor to
  bound it) now has its record TTLs clamped to 0 as well; they were left above the cap.
- `dnskit::dnssec`: a record the resolver repeats is returned once in `Validated::records`. The signature was already
  checked over one copy, but every copy came back. A repeated CNAME, DNAME or CNAME made from a DNAME no longer makes
  the answer `Bogus`.
- `--help` works on every `dnskit` subcommand, and the README lists the type mnemonics. `examples/resolve` exits non-zero\
  when a lookup fails, and `dnskit-dot` and `dnskit-doh` print their usage for command-line errors only.
- `dnskit` CLI: record lines read back as zone text. Types the zone format has no text for print as `TYPEnnn \\# ...` with\
  their mnemonic in a comment, and the zone loader takes a TLSA with no association data in that generic form. Long RDATA goes on several lines. The
  loader still refuses MD, MF and DNAME records, which a zone here cannot hold.
- A zone load error reads as a sentence (`zone: z.test. SOA: there is no SOA record at the zone origin`) where it was a
  debug dump; `ZoneErrorKind` implements `Display`. `dnskit answer` documents that a finding about the whole zone has
  no line number.
- Zone text that starts with a UTF-8 byte order mark loads; it was refused as `line 1: NoOrigin`.
- `dnskit-tls`: `Pin::observe` refuses a `name:port` server name, as the clients do; it sent no SNI and could report the
  pin of another certificate.
- `dnskit::dnssec`: what NSEC records prove no longer depends on the order they arrive in. Of two records that match or
  cover a name, such as a stale one replayed beside a current one, the first in a fixed order (owner, next name, type
  bits) is used, as already for NSEC3, instead of the first in the response. The fixed order does not prefer the current
  record.
- `dnskit-tls`: `exchange` takes an error reply with no question section (REFUSED, SERVFAIL, FORMERR and the like),
  where DoT waited out the timeout and DoH reported that the response did not answer the query; and both transports
  refuse, before connecting, a query shorter than a header or longer than 65535 octets (DoH sent both).
- `dnskit::dnssec`: the `ttl_cap` of an Insecure answer, NODATA or name error from a signed zone with no usable DS (an
  island of security, or only unsupported algorithms) is bounded by the DS RRset or the proof of its absence at the
  parent; it took the unverified TTLs of the response alone.
- `dnskit::dnssec`: a CNAME in the answer to a DS question is judged in the parent's scope. An unsigned CNAME at the
  question name of a DS question, put in front of the signed proof of an insecure delegation, was judged in the child's
  scope and turned a Secure no data answer into an Insecure one holding the CNAME (and a forged DS or a CNAME target's
  name error with it); it is Bogus now (RFC 4035 section 5.2, RFC 2181 section 10.1).
- `dnskit::dnssec`: every enclosing signer of an RRset or DS is tried, at most `max_rrsigs` of them, and a fake RRSIG
  naming an enclosing name whose zone cannot be established no longer decides the verdict ahead of the genuine one.
- `docs/dnssec-usage.md` and `docs/dnssec-design.md`: what a direct DS question does over `max_nsec3_iterations`
  (Secure unless it is a delegation without a DS), that an honest wildcard answer in such a zone is Insecure and so
  switches DANE off, that `exchange` checks QR and the question, and a section "Operational limits that fail closed"
  (NXDOMAIN from 5461 NSEC3 iterations and every denial below the apex from 16384 are Bogus under the hash budget, and
  how to raise it). The `validate` example prints record TTLs less the `Age`, as it does the retention.
- `dnskit-tls`: `exchange` takes as the reply only a message that has the query's ID, has QR set and repeats the query's
  one question (name compared with case folded), over DoT and DoH, so a pinned server cannot have the query echoed back
  or a reply to another question taken.
- `dnskit-tls`: a DoT connection is kept for the next query only when the reassembler holds no part of a frame and
  nothing is waiting on the socket (as DoH already did); a query too long to frame is refused before the kept
  connection is taken, so it no longer costs a healthy one.
- `dnskit::dnssec`: the verification cost of a signed CNAME chain was quadratic in its length. `advance` walks the
  chain again after every response and each link's RRset was verified, and charged against `max_verifications`, once
  for every link after it, so 6 links were Bogus (`Limit(Verifications)`) at the default 32 and the documented 8 were
  out of reach. The verdict on an RRset is now kept for the validation (by owner, type and response), so the cost is the
  keys above the chain plus one verification per link (7, 8, 10, 12 and 14 for 1, 2, 4, 6 and 8 links in one zone, from
  8, 11, 20, 33 and 50). The budget is unchanged: every distinct RRset is still charged.
- `dnskit::dnssec`: with a trust anchor below the root, a signer or proof zone above the deepest anchor at or above the
  name no longer downgrades forged data to Insecure. A signature, an SOA or an NSEC proof from `com.` over a name under
  an anchored `cloudflare.com.` is `BogusReason::SignerNotEnclosing` (RFC 4035 5.3.1), for answers, negative answers and
  the DS absence proof alike.
- `dnskit::dnssec`: a DS RRset signed by the zone it describes is no longer accepted when the DS is asked for directly
  (`validate_set`) or checked with `verify_rrset`; its signer must be the parent (RFC 4035 5.2).
- `dnskit::dnssec`: cached zones and delegations are tied to Unix time as well as to the monotonic clock. A cached DNSKEY
  set is no longer used after the Unix time passes the signature that authenticated it (it was, when the Unix time
  jumped ahead of the monotonic clock), and an entry or remembered failure stored at a later monotonic time than the
  present one counts as expired. `now` must still advance with real time: a caller passing zero every time gets no
  expiry from it.
- `dnskit::dnssec`: a zone rebuilt from a cached DS no longer takes the DS's original lifetime but what it has left, so
  it cannot outlive the DS signature (RFC 4035 5.3.3).
- `dnskit::dnssec`: an Insecure zone status is cached for the TTL and signature lifetime of the DS RRset or the proof of
  its absence that made it so, not for a day (RFC 4035 5.3.3).
- `dnskit::dnssec`: `usable_ds` drops SHA-1 DS records only for a SHA-256 or SHA-384 DS whose algorithm is supported, so
  `{alg 8 SHA-1, alg 12 SHA-256}` is no longer an empty set that made the zone Insecure (RFC 4509 3, RFC 6840 5.2).
- `dnskit::dnssec`: an NSEC3 record over the iteration limit no longer makes any denial Insecure. The records are still
  checked within the hash budget and only a proof that holds is `Nsec3Iterations`, so an unrelated signed record of a
  high-iteration zone cannot strip a secure delegation's DS; when one hash costs more than the budget, a DS absence is
  Bogus and other denials stay Insecure (RFC 9276 3.2, 4; RFC 5155 8).
- `dnskit::dnssec`: a repeated record in a validly signed DNSKEY set counts once (RFC 4034 6.3) and is cached once. It was
  cached as received, so one such response made every later answer of the zone fail the key-tag limit until the entry
  expired.
- `dnskit::dnssec`: a DS asked for directly at an insecure delegation (or at a name that is no delegation) is a no data
  answer, Secure with an NSEC or NSEC3 proof and Insecure under an Opt-Out span. It was Bogus ("not of the kind asked
  for") (RFC 4035 3.1.4.1, RFC 5155 8.6, RFC 6840 4.4).
- `dnskit::dnssec`: the limit of 8 DS records in a delegation's set is enforced (`Limits::max_ds`, `Bogus` with
  `LimitKind::Rrset`); identical records count once.
- `dnskit::dnssec::denial`: the verdict of NSEC3 records no longer depends on their order in the response. Records that
  overlap and disagree on Opt-Out gave Secure in one order and Insecure in the other; the Opt-Out record now decides.
- `dnskit::dnssec`: `Validator::new` refuses a zone whose trust anchors the policy cannot use at all (a DS anchor with an
  unsupported algorithm or digest type, a DNSKEY anchor of an unsupported algorithm): `ValidatorError::UnusableAnchor`,
  with `TrustAnchors::unusable_zones` naming them. The zone was silently Insecure, which fails open.
- `dnskit::dnssec`: docs: `Validated::response` is the resolver's unauthenticated message; the design no longer says
  Ed25519 awaits a `cryptokit` release or that Ed448 is unsupported (both verify). The signed DNAME placeholder test is
  an integration test (`tests/dnssec_signed_answers.rs`) with the rewritten-CNAME and bad-signature cases.
- `dnskit decode` and `dnskit answer` print a name as `Name`'s `Display` does: `;`, `(`, `)` and `"` in a label are quoted
  with a backslash, as is a `$` that opens the name. `a;b.test.` used to print raw and, pasted as an owner into zone
  text, started a comment. The output differs from before only for names holding those octets.
- `Name`'s `Display` quotes `;`, `(`, `)` and `"` in a label with a backslash, and a `$` that opens the name, as RFC 1035
  section 5.1 asks. `a;b.test.` used to print raw and, pasted as an owner in zone text, started a comment. The output
  differs from before only for names holding those octets, and `Name::from_presentation` and the zone text parser read it
  back.
- A zone text refused by the zone model reports the line of the record the builder stopped at. It used to take the first
  or last record with the same owner and type in the whole file, which was the wrong line when an earlier record failed
  (a TTL mismatch, duplicate or second CNAME followed by more records of the set, or an unstorable type).
- `Response::negative` applied the default TTL cap to the TTL it reported whatever cap the response was read with
  (`parse_with_ttl_cap`, `from_message_with_ttl_cap`), so a negative TTL could outlive the cap the addresses honoured. It
  now uses the caller's cap, and also caps the SOA MINIMUM, which was not capped before.
- `dnskit decode` and `answer` write a TLSA with no association data in the generic form of RFC 3597 (`\# 3 ...`), not as a
  line with its last field missing. Zone text still refuses such a record in either form.
- With RD set, the stub no longer takes as "no data" an empty NOERROR reply with RA and AA clear and no SOA; it asks the
  next server.
- A stub lookup that a server answers with a CNAME to a `.local` name clears the failure remembered for the question.
- The stub no longer retries without the OPT record while `Policy::padding` is set, which sent the query unpadded after a
  FORMERR or, with `EdnsFallback::OnFormErrOrTimeout`, a timeout. A server without EDNS is passed over. This covers
  `dnskit-tls`, which always pads.
- A compression pointer in the RDATA of one of those eight types is no longer copied into another message, where it
  pointed at unrelated data.
- The responder answers NXDOMAIN for `.onion` names, not REFUSED or zone data (RFC 7686 section 2).
- The responder answers `.localhost` and `.invalid` names itself (RFC 6761 sections 6.3 and 6.4): the loopback address
  for A and AAAA queries of a `.localhost` name and no data for other types, and NXDOMAIN for `.invalid`. They used to
  be REFUSED, or served from a loaded zone. A zone loaded under either name still loads but its records are no longer
  served, and a CNAME, NS, MX or SRV target under either name is no longer followed or added.
- The responder judges the OPT record before the opcode and question count: an unsupported EDNS version is now
  BADVERS and a second or malformed OPT is FORMERR on a message that used to get NOTIMP or a QDCOUNT FORMERR
  (RFC 6891 sections 6.1.1 and 6.1.3).

- The responder no longer answers QTYPE ANY with a synthesised HINFO at a name (or wildcard) that owns a CNAME, which
  RFC 8482 section 4.2 does not permit. It answers with the CNAME alone, without following it. A long CNAME over UDP is
  subject to the amplification cap like any other answer.
- `client`: a matching UDP reply with TC set that does not decode (cut inside a record, or a malformed OPT) now gives
  `Outcome::RetryOverTcp` with the header and question, instead of being ignored until the caller timed out (RFC 2181
  section 9).
- `ZoneBuilder` and the zone-text loader now refuse the same record types: 0 and 65535 (reserved), 41 (OPT) and 128 to 255
  (query and meta types, RFC 6895 section 3.1). The builder used to accept 0, 128 to 248 and 65535, and the loader 129 to
  248. A zone holding one of these types no longer loads.
- `dnskit::dnssec`: a direct DS question answered by the zone whose apex the name is, with a signed no data proof, is
  `BogusReason::DsFromChildSide` as the DS lookups of the chain already were. It was rejected only through the SOA bit
  of the apex NSEC or NSEC3 record, so a signed child-side proof without that bit was a Secure no data answer. The
  parent's NSEC record is the only proof that a DS does not exist (RFC 4035 5.2).
- `dnskit::dnssec`: a DNSKEY with the REVOKE flag (RFC 5011 3, 7) is no longer used. It was matched by a DS or a DNSKEY
  anchor and verified RRSIGs, though a revoked key must not be used for anything but validating its own revocation
  (RFC 5011 2.1). `Dnskey::is_revoked` and `Dnskey::REVOKE` are new. A revoked key is not counted toward the key tag
  limit, and a zone whose only authenticating key is revoked is Bogus. Revocations are not tracked: this is not RFC 5011
  anchor management.
- `dnskit::dnssec`: `Validated::ttl_cap` of a Secure negative answer is also limited by the SOA's MINIMUM field, so it is
  the lesser of the MINIMUM, the SOA's TTL and the signature lifetimes, as for an Insecure one (RFC 2308 3 and 5,
  RFC 9077 3). Only the SOA's own TTL bounded it before.
- `dnskit::dnssec`: NSEC3 records whose iteration count is more than the hash budget can pay for even once (16384 by
  default) no longer stand for the denial of any name. A signed NSEC3 record of an ancestor zone, replayed as the
  negative answer for a name of a Secure child zone (or as the proof of a wildcard expansion), made the answer Insecure
  (`Nsec3Iterations`) and hid the child's Secure data. Such a count is now Insecure only for the zone's own apex, and
  Bogus below it (`InvalidProof::UnaffordableBelowApex`, new). RFC 9276 3.2 permits SERVFAIL for these counts.
- `dnskit::dnssec`: a Unix time within a few seconds of `u64::MAX` no longer overflows (a panic in a debug build) when
  time passes inside a validation; the clock saturates.
- `dnskit::dnssec`: `Validated::ttl_cap` counts from the end of the validation. The seconds a signature or a TTL had
  when it was checked were handed on as they were, so a result could be kept for as long again as the validation had
  taken (a DS signature with 52 s left at the end was reported as 64). The time the validation took is now taken off.
  A result that cannot be kept is `0`, as before.
- `dnskit::dnssec`: a CNAME question at a name under a DNAME is answered by the DNAME and the CNAME made from it, with
  their security, and no longer goes on into the target's zone. It was a negative answer, Insecure when the target
  lies in an unsigned zone, so DANE could not learn the security of the first alias (RFC 7672 2.1.3 and 2.2.2; RFC 6672
  3.2). Questions of other types are unchanged: the security is the weakest link.

## [0.1.1] - 2026-12-06

Never published to crates.io: these changes ship with the next release.

A patch release. 0.1.0 (published 2026-12-05) did not compile on Rust 1.85 although it declared that minimum, and had a
zone-text TTL bug; both are fixed here. Consider 0.1.0 superseded.

### Fixed

- **Build on the declared MSRV:** a let-chain in `wire::name` needed Rust 1.88; the workspace now builds, tests and
  lints clean on Rust 1.85.1.
- Zone text: after `$TTL`, records without an explicit TTL take the `$TTL` value (RFC 2308 section 4); a record's own
  TTL no longer changes the default.
- Zone text refuses the reserved type 65535 in the generic form.
- Zones refuse an RRset too large for one TCP message; duplicate detection and the responder's additional-section
  fitting are no longer quadratic; the CNAME chain stops at the documented 8.

### Changed

- `Message::encode` refuses values the decoder would reject (empty TXT, wrong-arity name lists, malformed data under a
  structured type); `wire::Error` prints a readable message per variant.

### Added

- Opt-in wildcard synthesis (RFC 4592): `ZoneBuilder::enable_wildcards()`; off by default.
- Zone text: RFC 3597 generic syntax (`TYPEnnn \# len hex`, `TYPEnnn`, `CLASS1`) for unknown and known types; reverse
  zone (`in-addr.arpa`, `ip6.arpa`) tests.
- `examples/serve.rs`: a std-only UDP and TCP server driving the responder, with `docs/integration.md` and real-socket
  interop tests (not part of the published package). Its port-0 bind, logging, write deadline and wildcard warning were
  hardened after review.
- `examples/fuzz_stdin.rs` and `docs/fuzzing.md`: a dependency-free harness (and seed-corpus writer) for an external
  fuzzer; no `cargo fuzz` target set, which would need a third-party dependency.
- `tests/iana_registry.rs`: pins every named constant to the IANA DNS registry (skips when the registry file is absent;
  an always-on table protects the constants the responder depends on). `tests/send_sync.rs` pins `Responder`,
  `ZoneSet` and `Zone` as `Send + Sync`.
- `docs/pxekit-adoption.md`: what `pxekit` would change to use dnskit.

## [0.1.0] - 2026-12-05

### Added

- `dnskit::wire`: the DNS wire codec: header, names with compression read (pointers must target a strictly earlier
  offset; loops, forward pointers and header pointers are distinct errors) and write, questions, records, typed and
  opaque RDATA (RFC 3597), the EDNS(0) OPT record, `Message::decode` and `encode` with a size cap.
- `dnskit::stream`: `frame` and `frame_with_max` write a two-octet length prefix and a DNS message as one buffer;
  `Reassembler` reads a byte stream in arbitrary pieces, holds at most one partial message and refuses a zero,
  short or oversize length before buffering the body.
- `dnskit::zone` and `zone::text`: validated static zones (one SOA, no CNAME beside data, one TTL per RRset, no
  delegation) and a master-file subset parser with line-numbered errors and input caps.
- `dnskit::server`: the `Responder` (a pure function from request bytes and a transport to a reply or a drop), with
  NXDOMAIN, NODATA and empty non-terminal handling, EDNS and BADVERS, UDP size and TC rules, an amplification cap, and
  the RFC 8906 conformance table.
- `dnskit::client`: `Query`, `Pending` and `PendingSet` matching, and `Response` parsing.
- `dnskit-cli` (binary `dnskit`): `decode`, `encode-query` and `answer --zone`.
- `tests/lint.rs`: fails the build when library source names a socket, file, clock, thread, environment,
  randomness, hash map or `unsafe`.
- Deterministic mutation corpora over the codec, the client and the responder, and simulated UDP and TCP exchanges.
- Release metadata, crate READMEs and licence copies, and a tag-triggered release workflow.
