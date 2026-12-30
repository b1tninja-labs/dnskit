# Using the DNSSEC validator

How to run `dnskit::dnssec::Validator` on real I/O, read what it says and know what it does not do. The reasons for
the shape are in `docs/dnssec-design.md`; this is the user's side. It is the module `dnskit::dnssec`, sans-I/O, behind
the `dnssec` cargo feature, off by default (`features = ["dnssec"]`; not yet in a published release).

## Try it

    cargo run -p dnskit-tls --features dnssec --example validate -- cloudflare.com A --doh https://1.1.1.1/dns-query
    cargo run -p dnskit-tls --features dnssec --example validate -- isc.org NS --server 9.9.9.9 --udp

`--server IP[:PORT]` asks a recursive resolver over TCP (with `--udp`, over UDP and then TCP when truncated), `--doh URL`
uses DNS over HTTPS, for networks that block port 53. It prints each query, the key pin of the DoH server, the verdict and
the records. The exit status is 0 for an answer (Secure or Insecure) and 2 for Bogus or Indeterminate.

The DoH transport of the example is `dnskit_tls::DohClient::exchange` (see "Over DoT or DoH" below), so the example lives in
`crates/dnskit-tls`. The example trusts the first key it sees (`Pin::observe`) unless `--pin BASE64` is given, and checks the
handshake signature either way. That is fit for a test tool and not for a program: pin the key. The helper in
`crates/dnskit-tls/tests/live_support/mod.rs` only reads the URL and keeps the tape of messages. It also backs `crates/dnskit-tls/tests/live_interop.rs`, which validates nine real names and is ignored because
it needs the network and the answers move:

    cargo test -p dnskit-tls --features dnssec --test live_interop -- --ignored --nocapture

## Building a validator

    let policy = Policy { tcp: TcpUse::Always, ..Policy::default() };      // dnskit::client::stub
    let stub = StubResolver::new(policy, 1)?;                              // one server, number 0
    let mut config = ValidatorConfig::default();
    let mut validator = Validator::new(stub, root_anchors(), config)?;

`Validator::new` refuses a stub policy that never uses TCP (`ValidatorError::NoTcp`: a signed answer is often too big
for UDP and a truncated one cannot be checked) and one without EDNS (`NoEdns`: DO travels in the OPT record). The
validator sets DO and CD on its own queries, so a resolver's verdict never hides data and its AD bit is never trusted.
The resolver must be recursive, and it can be an untrusted one: it can withhold an answer, and it cannot forge one, but it can replay one (see "Preconditions and inherent limits" under DANE).

**Anchors.** `root_anchors()` is IANA's pair of root key signing key DS records, dated by `ROOT_ANCHORS_RETRIEVED`
and checked again at each release. They are replaceable, not updated: there is no RFC 5011 rollover, so a program that
runs for years takes its anchors from a source it maintains. Build your own with `TrustAnchors::new()`, `push_ds(zone,
ds)` and `push_dnskey(zone, key)`: an anchor may be at a zone below the root (a private zone, a test zone), and the
validator takes the nearest anchor at or above a name. With no anchor above a name the answer is Insecure
(`InsecureReason::NoTrustAnchor`), not an error.

**Policy** (`config.policy`, a `Policy`):

- `allow_sha1_signatures`, off: signature algorithms 5 and 7 are then treated as unsupported (RFC 9905 section 2), so a
  zone signed only with them is Insecure (`NoSupportedDs`). Turning it on is a departure that a program should report.
- `ignore_sha1_ds_when_stronger`, on: a DS with a SHA-1 digest is ignored when the same DS RRset holds a usable DS with
  a SHA-256 or SHA-384 digest, which is RFC 4509 section 3 (a SHOULD, about the RRset and not about a key). The
  consequence to know: a zone with two KSKs where one is named only by a SHA-1 DS cannot be entered through that key.
  RFC 9904 section 4 has validators implement SHA-1 DS digests (MUST), so a program that wants every usable DS to
  count turns this off.
- `clock_skew`, zero seconds: forgiven at each end of a signature's validity.
- `limits`: key sizes (RSA 1024 to 4096 bits by default, exponent of at most 32 bits; `min_rsa_bits` can be lowered to the 512 bits RFC 5702 section 2.1 allows for a zone that signs with such a key) and the sizes of RRsets, RRSIG sets and key
  sets. `config.max_queries` (64), `max_cname_links` (8), `max_cache_ttl` (a day), the cache capacity and the failure
  memory (`failure_first`, `failure_max`, `failure_capacity`) are the other knobs.

## The step and receive loop

A `Validation` is one question; there is no clock and no socket, so the caller supplies both.

    let mut validation = validator.validate(name, qtype, start.elapsed(), unix_now)?;
    let result = loop {
        match validation.step(&mut validator, start.elapsed(), unpredictable_id()) {
            ValStep::Send { server, transport, message, timeout } => {
                // write `message` to server `server` over `transport` (UDP, or TCP with the length prefix of
                // dnskit::stream::frame), wait at most `timeout`, and give each message that arrives to
                // validation.receive(&mut validator, start.elapsed(), bytes) until it returns None.
            }
            ValStep::Done(result) => break result,
        }
    };

- `start.elapsed()` is the monotonic time, the same `Duration` for the stub; `unix_now` is the Unix time at the moment of
  `validate`, taken to advance with it, and it is what the signatures' validity is judged against. A wrong clock makes
  good answers Bogus, so check it first when a known-good name fails.
- The ID given to `step` must be unpredictable (RFC 5452 section 9.2); `receive` ignores anything that is not the answer
  to the send in flight and says why (`Some(IgnoreReason)`), and `None` means it was taken.
- Calling `step` again after a wait that got no answer is how a timeout is reported; the stub's policy then retries,
  changes server or transport, or fails with `Indeterminate`.
- One validation sends several queries: about six for a cold third-level name (the answer, then DNSKEY and DS up the
  chain), fewer when the caches know the zones. DoH replies carry ID 0 (RFC 8484 section 4.1) and `DohClient::exchange` puts the query's ID back, so
  they go straight to `receive`.
- Keep the `Validator` for the life of the program: its caches of authenticated zones and delegations (bounded, capped
  by TTL) and its memory of failures are what keep a second lookup cheap and a Bogus zone from being asked again at
  once. `Validator::forget` clears them.

## Over DoT or DoH

`dnskit-tls` (not published; its library depends on `dnskit` without the `dnssec` feature) carries the validator's bytes with its pinned
connection: `DotClient::exchange(&query, timeout)` and `DohClient::exchange(&query, timeout)` return a
`Reply { message, age }`, over the one connection the client keeps and replaces when the server closes it. The server is
authenticated by the pin of its public key, or nothing is sent.

    let policy = Policy { tcp: TcpUse::Always, padding: Some(128), ..Policy::default() };
    let mut validator = Validator::new(StubResolver::new(policy, 1)?, root_anchors(), ValidatorConfig::default())?;
    let mut client = DohClient::new(server, Some("one.one.one.one".into()), DOH_PATH, vec![pin], Policy::default())?;
    let mut validation = validator.validate(name, qtype, start.elapsed(), unix_now)?;
    let result = loop {
        match validation.step(&mut validator, start.elapsed(), unpredictable_id()) {
            ValStep::Send { message, timeout, .. } => {
                if let Ok(reply) = client.exchange(&message, timeout) {
                    validation.receive(&mut validator, start.elapsed(), &reply.message);
                }   // on an error, `step` again counts the send as unanswered
            }
            ValStep::Done(result) => break result,
        }
    };

- The exchange adds nothing, padding included: set `padding` in the policy of the validator's stub (RFC 8467), as above.
  The `Policy` given to the client is not used for queries.
- Over DoH the query is sent with ID 0 and the reply comes back with the query's ID, nothing else changed. The TTLs
  are as the server sent them, which is what the signatures are checked against. `Reply::age` is the `Age` of the
  response in seconds (RFC 8484 section 5.1; 0 over DoT): a program that keeps `Validated::ttl_cap` takes the largest
  age it saw from it, as the validator does not know it (RFC 8484 5.1 asks a DoH client to account for `Age`; the `validate`
  example does, through `live_support::retention`).
- Over DoT the reply is the first message with the query's ID, and over DoH any response body of a header's length or
  more; the frame of a DoT reply and the body of a DoH one are not otherwise interpreted. `exchange` checks QR and the
  one question of the query (the name with ASCII case folded) and passes over or refuses what fails either, but not the
  flags, the answer or the server it came from: `receive` does, so never use the bytes of a reply except through
  `Validation::receive`.
- `ExchangeError::Refused` means the server's key is not the pinned one and nothing was sent; it will not heal by
  retrying, so stop. `Failed` is a timeout or a bad HTTP response and is what `Indeterminate` is made of.

## Results

`ValStep::Done(Result<Validated, ValidationError>)`:

| Result | Meaning | What to do |
|---|---|---|
| `Ok`, `Security::Secure` | An unbroken chain from an anchor covers every record, or covers the proof that there are none. | Use it. This is DANE's "authentic data". |
| `Ok`, `Security::Insecure(reason)` | The answer is valid and cannot be authenticated, and no attacker is implied: no anchor above the name, a proved insecure delegation (`InsecureDelegation`), an Opt-Out span (`OptOut`), no DS with a supported algorithm (`NoSupportedDs`), NSEC3 iterations over the local limit (`Nsec3Iterations`). | Use it as an unauthenticated answer. Not for DANE. |
| `Err(Bogus(reason))` | Something that must be true of a secure chain is false: a DS no key matches, a bad or expired signature, an unsigned answer in a signed zone, a denial that does not prove what it says, a resolver that stripped the DNSSEC data, a limit passed, a DNAME whose CNAME is not the one it implies. No records are returned. | A temporary failure (SERVFAIL). Never treat it as "no such name" and never fall back to the unvalidated answer. The same question is refused for a while without asking again (`Remembered`). |
| `Err(Indeterminate(reason))` | A lookup the validation needed failed at the resolver (timeout, SERVFAIL). Nothing is known about the data. | Retry, or try another resolver. |

`Validated` has the question, `final_name` after CNAME links, `kind` (`Positive`, `NoData`, `NxDomain`), the records
(each CNAME link and the RRset asked for, without RRSIGs), the response the chain ended in, `ttl_cap` (the most seconds to
keep the result, counted from when the validation ended: the least of the TTLs and the signature lifetimes it rests on,
less the time the validation took) and `queries`. For an answer that is a negative one after a CNAME or DNAME link,
`records` holds the links that led to it and none of the type asked for (a TLSA name that is a CNAME to a name with no
TLSA record is `NoData`, Secure, with `records` of the CNAME): test `kind`, never `records.is_empty()`. `security` is
the weakest of all the links, not the first: a CNAME into an unsigned zone makes the whole answer Insecure.

`BogusReason`, `InsecureReason` and `IndeterminateReason` are `non_exhaustive` and implement `Display`; match on the
ones you act on and print the rest. Reading the reasons of a failure is how the live tests were checked.

## DANE

For TLSA lookups (RFC 7672 for SMTP), per `docs/dnssec-design.md`. `smtpkit` is not wired to this yet (design stage 6),
and the design says not to rely on the validator for DANE before its stage 5 is done.

Preconditions of the caller:

- Trust anchors that are not empty. A `TrustAnchors` with nothing in it makes every answer Insecure, which for DANE is
  "no DANE here": use `root_anchors()` or the anchors of the zone you mean to trust, and `assert!(!anchors.is_empty())`
  at start-up.
- A correct Unix clock: it decides every signature's validity. A clock that is wrong makes good signatures Bogus or
  expired ones good. Pass the monotonic time and the Unix time of the same instant.
- Bogus, Indeterminate and any other `Err` are lookup errors, temporary failures, never "no such name" and never a
  downgrade to the unvalidated answer (RFC 7672 sections 2.1.1 and 2.2).
- Keep an answer for `ttl_cap` seconds, not for the records' TTLs, and give an Insecure answer a short, clamped TTL of
  your own as well: its cap bounds how long the answer may be kept, which is not how long the data may be used.
- Never read `Validated::response`: it is the resolver's raw message and nothing in it is authenticated.
- ANY is not proof of completeness: a Secure answer to ANY says every RRset it lists validates, not that no other
  RRset exists.
- `AnswerKind::YxDomain` can be Secure (a DNAME that would make the name too long, proved by the DNAME). Treat it as an
  error for a lookup of an address or TLSA record: there is no such name to connect to.
- Test `kind`, not whether `records` is empty (see Results).
- Compare names case-insensitively: `final_name` and the owners in `records` keep the case the resolver sent.
- Check the source address and port of every message yourself: `Validation::receive` takes no peer, so it cannot tell
  a reply from the server that was asked from a spoofed one that carries the right ID and question. Use
  `TcpUse::Always` or an authenticated transport (`dnskit-tls`), where the connection is the check.

Inherent limits. These are not bugs awaiting a fix; a DANE deployment has to live with them:

- Replay. A resolver cannot forge signed data, but it can replay it: a validly signed answer, and a validly signed
  NSEC or NSEC3 denial, is accepted until its RRSIG expires, so a TLSA record that was removed, or a denial that was
  later superseded, can be shown again for as long as the signature lives. Short signature lifetimes at the zone are the
  only defence.
- Opt-Out. A name that does not exist under an Opt-Out NSEC3 span, and an answer synthesised from a wildcard under one,
  is Insecure (RFC 5155 sections 6 and 8.4): the zone has not signed a proof about it. A deployment that relies on a
  wildcard TLSA or address record in an Opt-Out zone can be downgraded to "DANE does not apply" by whoever sits between
  the validator and the zone's data. Publish explicit records for names that carry DANE.
- Wildcards over the NSEC3 iteration limit. In a zone whose NSEC3 count is above `max_nsec3_iterations` an honest
  wildcard answer is Insecure (`foo.wild.ex A` at 51 iterations is `Insecure(Nsec3Iterations)`), because the proof that
  no closer name exists is not accepted at that count; from 16384 it cannot be hashed at all and the answer is Bogus
  (see "Operational limits that fail closed"). So below 16384 a wildcard TLSA or address record in such a zone switches
  DANE off, with no attacker involved, as an Opt-Out span does. Publish explicit records there too, or have the zone
  lower its count (RFC 9276 section 3.1 recommends 0).
- Who sends the bytes. A single Bogus answer is final for its question and is remembered for `failure_first` (5
  seconds), doubling to `failure_max` (300 seconds, the ceiling of RFC 9520 section 3.2). A UDP spoofer who guesses the
  ID and the port can pin a name Bogus for a while, which for DANE is a delay of delivery and not a downgrade.
  Mitigation: TCP, DoT or DoH (`TcpUse::Always`, `dnskit-tls`).

What to do with a result for the TLSA records of a name (RFC 7672 section 2.2). The table reads per candidate TLSA base
domain: with no alias the only candidate is the server's name; behind a CNAME or DNAME alias with a Secure expansion
there are two, the fully expanded name first and the unexpanded one second (2.2.3). Each is prefixed with
`_<port>._tcp` and looked up as a TLSA question. Intermediate names of the CNAME expansion are never candidates, even
when Secure (2.2.3). The first candidate that yields a Secure TLSA RRset is the TLSA base domain. When the expanded
name yields no TLSA records or only Insecure ones, the unexpanded name MUST be tried (2.2.3, 2.2.2).

| Result for one candidate | Action |
|---|---|
| Secure, `Positive` | Usable records: this candidate is the TLSA base domain, TLS is mandatory and the server must authenticate by them. Only unusable records: TLS is mandatory, authentication is not (2.2, 2.2.3). |
| Secure, `NoData` or `NxDomain` | No TLSA records at this candidate: try the next candidate. |
| Insecure, whatever the `kind` | No Secure TLSA records at this candidate: try the next candidate. |
| Bogus, Indeterminate, any `Err`, `YxDomain` | Lookup error, for any candidate: the server is unreachable for now; fall back to the next server or delay delivery (2.2, 2.1.1). Do not go on to the next candidate. |
| No candidate yielded a Secure TLSA RRset | DANE does not apply to this server: pre-DANE opportunistic TLS, cleartext allowed (2.2.3, 2.1.1). |

What to do with a result for an address lookup (A or AAAA) of a server name, which comes before the TLSA lookup
(RFC 7672 sections 2.2.2 and 2.1.3):

| Result | Action |
|---|---|
| Secure, `Positive`, `final_name` equal to the name asked | No CNAME. Look up the TLSA records at the name. |
| Secure, `Positive`, `final_name` another name | A CNAME or DNAME chain whose every link is Secure. Two candidate TLSA base names: `final_name` first, then the name asked (2.2.2). |
| Insecure, `Positive`, no alias | Do not look for TLSA records (2.2.2). |
| Insecure, `Positive`, through an alias | The weakest link is Insecure, and that may be the target's zone and not the alias's. Ask `validate(name, CNAME)` separately: if that is Insecure too, DANE does not apply; if it is Secure, treat it as the no-CNAME case with the name asked as the TLSA base (2.2.2, 2.1.3). |
| `NoData` or `NxDomain` | No address of this type: try the other type; with neither the server is unreachable (2.2.2). |
| Bogus, Indeterminate, any `Err` | Lookup error: next server or delay (2.2.2, 2.1.3). |

The first-CNAME rule (RFC 7672 section 2.1.3): `security` is the weakest of all the links, so it does not say whether the
name's own zone, where the alias is published, is signed. A separate `validate(name, CNAME)` gives that. It returns the
CNAME RRset at the name; when the name is under a DNAME it returns the DNAME and the CNAME made from it (RFC 6672
section 3.2) with the security of those two, and does not go on into the target's zone. At a name with no alias it is a
negative answer, Secure or Insecure.

## Operational limits that fail closed

Two edges of the NSEC3 handling are Bogus, not Insecure, because the validator cannot tell an honest zone from an
attacker with a signed record of an ancestor once the work it would have to do exceeds `DenialConfig::hash_budget`
(16384 SHA-1 invocations per proof, `ValidatorConfig::denial`):

- From 5461 iterations an honest NXDOMAIN, and a no data answer synthesised from a wildcard, are Bogus (SERVFAIL, as
  RFC 9276 section 3.2 allows): such a proof hashes at least three names, each costing the count plus one. A name further
  below its closest encloser hashes more and is Bogus at a lower count. A denial that
  hashes one name (no data at an existing name, a delegation without a DS, a wildcard answer) is still Insecure.
- From 16384 iterations a single hash is over the budget, and every denial below the apex is Bogus: those above, no data
  answers, a genuine insecure delegation (the absence of a DS) and so everything below it, DS questions, and wildcard
  answers. Only the apex's own no data answer is still Insecure; answers for names that exist, which need no denial,
  stay Secure.

Such zones are outside what the RFCs allow: RFC 5155 section 10.3 caps a count at 2500 even for a 4096-bit key and
RFC 9276 section 3.1 requires 0 of a zone that uses NSEC3. The budget stays as it is, since one that grew with the
count would hand the work to whoever signs the zone. A caller who must resolve such a zone raises `hash_budget` and `max_nsec3_iterations` together
(`DenialConfig { hash_budget, max_nsec3_iterations, .. }` in `ValidatorConfig::denial`), accepting that one hostile
response can cost that many hashes, and sizing `Limits` for it.

## Limits and what is not supported

- A DNAME is validated like any RRset in its zone and the CNAME made from it is checked against it (RFC 6672); the
  security of an answer through one is the weakest link. The owner of a DNAME is not redirected.
- No RFC 5011 rollover and no anchor storage; anchors are the caller's. A DNSKEY with the REVOKE flag is never used
  (RFC 5011 section 2.1): no DS or anchor matches it and it verifies no signature, so a zone that depends on one is
  Bogus.
- `Validated::response` is the resolver's raw message, unauthenticated: its AD bit, authority and additional sections and
  parsed addresses are not to be read as authenticated. Use `records`, `kind` and `security`.
- A trust anchor the policy cannot use (an unsupported algorithm or digest type) is refused by `Validator::new` as
  `ValidatorError::UnusableAnchor`, not taken for an Insecure zone.
- Signature algorithms: 8, 10, 13, 14, 15 and 16 verify as `cryptokit` allows; 5 and 7 only with `allow_sha1_signatures`;
  1, 3, 6 and 12 never; the others are unsupported, which makes a zone signed only with them Insecure, as RFC 6840
  section 5.2 says. DS digests 2 and 4, and 1 only where there is no SHA-256 or SHA-384 DS (or always, with `ignore_sha1_ds_when_stronger` off). The authority is `Policy::algorithm_status`.
- NSEC3 iterations above the local limit (`max_nsec3_iterations`, 50) make an answer Insecure (after the signatures
  checked), not Bogus, when the proof is one that the zone's own count weakens: a name error or no data answer for a
  name in the zone, a delegation without a DS, a wildcard expansion. A direct DS question is the exception: a proof that
  the name is no delegation (a no data answer or a name error) holds at any count and is Secure, as RFC 5155
  sections 8.6 and 8.9 have it; only a delegation without a DS (a matching record with the NS bit) is
  `Insecure(Nsec3Iterations)`. Data without signatures below a name that is no delegation is Bogus at any count. All of
  this holds only while `hash_budget` pays for the proof: a name error is Bogus from 5461 iterations or fewer and every
  denial below the apex from 16384 (see "Operational limits that fail closed").
- Per validation: 64 queries, 32 signature verifications, 2 keys per tag, 8 RRSIGs per RRset, 16 DNSKEYs, 8 DS records
  (identical ones count once), 256 records per RRset, 8 CNAME links. Reaching one is Bogus with its `Limit` reason.
- Only class IN. NXNAME is refused as a query type. A question the stub answers by itself (a local name) is an error from
  `validate`.
- One recursive resolver at a time is asked per send, and a resolver that is down is `Indeterminate`; the validator does
  not choose among resolvers beyond what the stub's policy does.
- It validates; it does not sign, recurse, store or fetch anchors, or speak DoT or DoH itself (`dnskit-tls` does, by
  `exchange`).
- Not yet in a published release, and the design records that it is not to be relied on for DANE before the hostile-zone and live
  interoperability stage is finished. The live test is a check against today's public zones, not a proof.
