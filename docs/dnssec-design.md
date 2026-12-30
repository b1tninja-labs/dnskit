# DNSSEC validation: design proposal

Status: proposal, 2026-12-13; stages 1 to 4 built 2026-12-19 and after. Stage 1 is the `dnskit` hooks. Stage 2
(records, canonical form, RRset verification), stage 3 (the chain of trust, the `Validator`, DS-based insecurity proofs,
positive answers with wildcard expansion and CNAME chains, the caches and failure memory) and stage 4 (the NSEC and
NSEC3 proofs of nonexistence, Opt-Out included, wired into the validator through the crate-internal `DenialProofs`
trait) are in `dnskit::dnssec` (`crates/dnskit/src/dnssec`, behind the `dnssec` feature). DNAME and ANY are validated. Stages 5 to 7 are not built. Sizes and
limits are estimates, and the owner decisions at the end are open.

## Scope and placement

A validator checks answers from a recursive resolver against caller-supplied DS or DNSKEY trust anchors (the root by
default). It does not rely on the resolver's AD bit, and does no signing, recursion, anchor storage or RFC 5011
rollover.

It is the module `dnskit::dnssec`, behind the `dnssec` cargo feature, off by default (D22 in `ROADMAP.md`). The
feature takes the first-party `cryptokit` from crates.io as an optional dependency, so a build without it keeps no
dependency (`tests/lint.rs` `features_off_has_no_dependency`, and `cargo tree` in CI). It only adds the module: since
features unify across a build, nothing about ordinary DNS decoding or behaviour may depend on it.

It was first a separate, unpublished crate, because `cryptokit` was then a git dependency, which a published crate
cannot carry. The trade-off as weighed:

| | Cargo feature in `dnskit` (chosen 2026-12-29) | Separate crate (until then) |
|---|---|---|
| `tests/lint.rs` | Covered (it scans all of `src/`) | Needs its own copy |
| CI and release | Extra all-features runs beside the default ones | CI picks up the member; `release.yml` needs a publish job and trusted publishing |
| Dependency | Optional in the published library | `dnskit` has none |

A feature can also be switched on by another workspace member, which hides breakage without it: so `dnskit-tls`
enables it only through its own `dnssec` feature, and CI checks `dnskit` with `dnssec` alone.

Additive changes to `dnskit` that it needs:

- `Query::checking_disabled` (RFC 6840 section 5.9).
- A raw resolve mode (DO and CD, no CNAME following) that hands over the accepted `Response`: `Answer` holds neither
  RRSIGs nor the authority section. New methods, because a new public field on `Answer` or `Policy` breaks struct
  literals.
- `Name::canonical_cmp` (the `Ord` of `Name` is not canonical order).

RRSIG, DNSKEY, DS, NSEC and NSEC3 can be parsed from `Rdata::Unknown`. No `cryptokit` type appears in the public API.

## State machine

`Validator` (stub, anchors, policy, caches) yields a `Validation` with the same `step`/`receive` loop as `Resolution`.
It refuses `TcpUse::Never` and a query without OPT.

- Fetch the answer first. If it is signed, climb from the RRSIG signer (DNSKEY, DS, parent signer) to an anchor. If it
  is unsigned, walk down from the anchor asking DS at each label until an insecure delegation is proved; finding none
  is Bogus (RFC 4035 sections 5 and 5.2).
- A cold lookup of a third-level name is about six sequential queries, so cache validated DNSKEY sets and delegation
  results, bounded and capped by TTL (RFC 4035 section 5.3.3).
- Remember validation failures briefly (RFC 9520 section 3.4, RFC 4035 section 4.7). A validation that stops at one of
  its own limits (queries, verifications, CNAME links) is a Bogus failure and is remembered the same way: the first
  time for `failure_first` (5 seconds), doubling on each repeat up to `failure_max` (300). When the entry expires the
  question is asked again, and the keys and delegations the failed attempt validated are still in the caches, so a retry
  can finish within the same budget where the first attempt ran out (`tests/dnssec_signed_limit_memory.rs`).

The library has no wall clock: `resolve` takes the monotonic `Duration` it takes today and a Unix time. Inception and
expiry compare with serial arithmetic (RFC 4034 section 3.1.5). No clock-skew allowance by default.

## Validation rules

- Canonical form (RFC 4034 section 6, with RFC 6840 section 5.1): lowercase the RRSIG signer and not the NSEC next
  name; original TTL; RDATA sorted and deduplicated. Opaque types that hold names need a walker per type. Key tags
  follow verified erratum 4552.
- RRSIG (RFC 4035 section 5.3): every validity check; one valid signature suffices (RFC 6840 sections 5.4, 5.11).
- NSEC (RFC 4035 section 5.4, RFC 6840 section 4).
- NSEC3 (RFC 5155 section 8, verified errata 3441 and 3544). An opt-out proof is never Secure.
- Wildcards need proof that no closer name exists (RFC 4035 section 5.3.4; RFC 5155 sections 8.7, 8.8).
- CNAME and DNAME: each link is validated in its own zone and the result is the weakest. A synthesised CNAME is checked
  against its DNAME (RFC 6672 sections 3.1 and 5.3): owner the queried name, target the substituted name, TTL zero or at
  most the DNAME's. The owner of a DNAME is not redirected (section 2.3). A substitution over 255 octets is the answer
  `YxDomain`, proved by the DNAME (section 2.2). `dnskit`'s stub drops a YXDOMAIN response as unusable, so that answer
  arises only from a NOERROR response that carries the DNAME.
- Compact denial (RFC 9824) validates as NODATA.

## Algorithms

The IANA registry is the authority (RFC 9904); `crates/dnskit/tests/dnssec_iana_registry.rs` checks the numbers against
IANA's files where they are present.

| Numbers | Plan |
|---|---|
| 8, 10, 13, 14 | `cryptokit` 0.2.0 from crates.io |
| 15 (Ed25519), 16 (Ed448) | Supported: verified through the same `cryptokit` release (RFC 8080), tested by `tests/dnssec_signed_algorithms.rs` |
| 5, 7 (SHA-1) | Implemented, off by default (RFC 9905 section 2) |
| 1, 3, 6, 12 | Never |
| 17, 18, 19, 23 | Unsupported |

DS digests 2 and 4; type 1 only when there is no SHA-256 or SHA-384 DS in the set (RFC 4509 section 3, a SHOULD), which `Policy::ignore_sha1_ds_when_stronger` (on by default) can turn off. A DS set with nothing supported is
Insecure (RFC 6840 section 5.2). NSEC3 hashing needs SHA-1 whatever the signature policy.

Revoked keys: a DNSKEY with the REVOKE flag (0x0080, RFC 5011 sections 3 and 7) must not be used as a trust anchor or
for any purpose except to validate its own revocation (section 2.1). The validator does not track revocations (no
hold-down timers, no persistent anchor store: RFC 5011 is the anchor manager's job and is out of scope), so the safe
rule is the simple one: a revoked key is never used. It is not matched by a DS or a DNSKEY anchor, it never verifies an
RRSIG, and it is not counted toward the key tag limit, since it cannot cost a verification. Its tag differs from the
tag of the same key before revocation, because the flags are part of the RDATA (section 2.1 note), so an RRSIG or DS made
before the revocation does not name it. A zone whose only authenticating key is revoked is Bogus, not Insecure.

## Limits

Against colliding key tags and NSEC3 hash floods, per validation: 64 queries, 32 signature verifications, 2 keys per
tag, 8 RRSIGs per RRset, 16 DNSKEYs, 8 DS, 256 records per RRset, 8 CNAME links and an NSEC3 hash budget. RSA keys at
most 4096 bits with a short exponent. Running out is Bogus with its own reason. NSEC3 iteration limits follow RFC 9276
section 3.2; an NSEC3 signature is verified before it is used to call a zone Insecure, and so is the proof itself: above
the limit the records are still checked, within the NSEC3 hash budget, and only a proof that holds is Insecure
(`Nsec3Iterations`). For a DS question that applies only to a proof of a delegation without a DS (a matching record with the NS
bit, or an Opt-Out span): a proof that the name is no delegation (a matching record with no NS bit, a name error, an empty
non-terminal, a wildcard no data) stays a proof of that, so data without signatures below it is Bogus at any count, not
Insecure (RFC 6840 section 4.4, RFC 4035 section 5; `tests/dnssec_signed_nsec3_stripped.rs`). An NSEC3 record that has nothing to do with the name proves nothing and is Bogus, or any signed
record of a high-iteration zone could stand for the absence of a DS and turn a secure delegation Insecure (RFC 5155
section 8, RFC 9276 section 4). When one hash at the count costs more than the budget, nothing can be checked: a denial
of data at the zone's own apex is Insecure as RFC 9276 section 3.2 allows. Below the apex it is Bogus, as is the absence
of a DS and a wildcard expansion (SERVFAIL, which the same section allows): nothing can be hashed, so the record cannot
be tied to the name, and the proof zone is chosen by whoever relays the response, so a signed NSEC3 record of an ancestor
with a high count could stand for the denial of a name that a Secure child zone holds. At the apex no other zone can
hold the name. What is not provable in that case is that the name is in this zone at all (RFC 5155 section 8 needs the
hash of the name); the signature only shows that the count was not altered (RFC 9276 section 3.2).

"Insecure above the limit for a proof that holds" has a second edge, the hash budget (`DenialConfig::hash_budget`, 16384
SHA-1 invocations per proof). A name costs the count plus one, and a name error hashes the name, each ancestor up to the
closest encloser, and the wildcard: at least three names. So a name error for a name one label below the apex of a
genuine zone is Insecure for counts from 51 to
5460 and Bogus (`HashBudget`, SERVFAIL, which RFC 9276 section 3.2 allows) from 5461, where three names cost more
than the budget (a deeper name turns Bogus at a lower count); a wildcard answer hashes one name and is Insecure up to 16383, refused from 16384. The budget is left
as it is. RFC 5155 section 10.3 caps a count at 2500 even for a 4096-bit key, and RFC 9276 section 3.1 has a zone publisher use 0,
and its section 3.2 lets a validator treat anything above 0 as insecure or answer SERVFAIL. So a zone with a count of
5461 to 16383 is above what RFC 5155 and RFC 9276 let it use, refusing it is within what a validator may do, and a
budget that grew with the count would hand the work factor to whoever signs the zone, which is what it
is there to stop. That Insecure turns into Bogus at a different count than `max_nsec3_iterations` departs from
RFC 9276 section 4 (`docs/rfc-map.md`, "Departure from RFC 9276"). A caller who wants a different edge changes `hash_budget` and `max_nsec3_iterations` together
(`docs/dnssec-usage.md`, "Operational limits that fail closed").

Two consequences of "only a proof that holds is Insecure" are worth stating. A direct DS question over
`max_nsec3_iterations` is answered by what the proof says: no DS at a name that is no delegation, and a name error, are
Secure (RFC 5155 sections 8.6 and 8.9), and only a delegation without a DS is `Insecure(Nsec3Iterations)`. And an honest
wildcard answer in a zone over the limit is Insecure (`foo.wild.ex A` at 51 iterations), since the proof that no closer
name exists is not taken as one, so a wildcard TLSA or address record there switches DANE off, as under an Opt-Out span.

A CNAME in the answer to a DS question is judged in the parent's scope, as the DS is: the name is where the DS would be,
on the parent side of a cut, and a CNAME cannot sit beside the NS of a cut (RFC 2181 section 10.1). Unsigned, it is Bogus;
judged in the child's scope it would have walked down to the proven-absent DS of an insecure delegation and made the
answer Insecure with the CNAME's content (`tests/dnssec_signed_ds_cname.rs`). When an RRset has RRSIGs from several enclosing
signers, every signer is tried (at most `max_rrsigs`), the first that verifies decides, and a signer whose zone cannot be
established is a failure among the others, not the verdict (RFC 4035 section 5.3.3; `tests/dnssec_signed_ds_signers.rs`).

Signer scope is a known limit. RFC 4035 section 5.3.1 says the Signer's Name of an RRSIG is the zone that contains the
RRset. The validator accepts any enclosing zone that is Secure and whose keys verify the signature, so a parent that signs a
name inside one of its own Secure children is believed (`tests/dnssec_signed_signer_scope.rs` pins this). Only the parent can do
it, and the parent already says which DS the child has, so it gains nothing it could not do by replacing the DS. A caller who
cannot accept a parent that speaks for its child's names has to check the zone cut itself.

An NSEC3 name error under an Opt-Out span still has to show the record for the wildcard at the closest encloser (RFC
5155 section 8.4). Only the no data answer for an empty non-terminal below an insecure delegation may leave it out
(verified erratum 3441, sections 7.2.3 and 8.5), and the validator tells the two apart by the response code, which no
signature covers: NXDOMAIN without the wildcard record is Bogus, any other code is Insecure no data, never Secure.
`DenialConfig::name_error_needs_wildcard_proof` (default on) turns the strict reading off.

What the rule buys is conformance with section 8.4 for an honest NXDOMAIN response that omits the wildcard record. It
does not stop an active resolver: the rule is selected by the unauthenticated response code, so a resolver that answers
NOERROR for a nonexistent name gets the erratum 3441 reading, an Insecure no data answer, whatever the setting. The
outcome is never Secure either way, and the default stays on.

## Results

`Ok` carries the answer and `Secure` or `Insecure(reason)`. `Err` is `Bogus(reason)`, with no records, or
`Indeterminate` with the lookup failure. No trust anchor counts as Insecure (RFC 7672 section 2.1.1, verified erratum
5395). A resolver that strips DNSSEC data gets its own Bogus reason.

For DANE in `smtpkit`: Secure is `authentic_data` true and Insecure false; Bogus and Indeterminate are temporary
errors, never "no such domain". It needs validated negative answers for TLSA and the security of the first CNAME
(RFC 7672 section 2.2.2).

## Build plan

| Stage | Size, code and tests | Delivers |
|---|---|---|
| 1. `dnskit` hooks | about 300 lines | Raw signed responses |
| 2. New crate: record parsing, canonical form, RRset verification, limits | about 1500 | Offline verification of an RRset |
| 3. Chain, DS denial, CNAME, caches | about 2000 | Secure positives and proven insecurity; anything unproven fails |
| 4. NXDOMAIN, NODATA, wildcard, DNAME | about 1500 | A complete validator |
| 5. Hostile zones, fuzz corpus, registry check, live interoperability, docs | about 1000 | Publishable |
| 6. `smtpkit` integration | about 300 | DANE without a trusted resolver |
| 7. Ed25519 | about 100 | Done with stage 2: Ed25519 and Ed448 verify with `cryptokit` |

Do not publish it, or rely on it for DANE, before stage 5.

## Test vectors

RFC 4034 section 6.1 (ordering) and 5.4 (DS); RFC 4509 section 2.3; RFC 4035 appendices A to C (algorithm 5, clock
set inside April and May 2004; appendix A also runs end to end through `Validator` with `allow_sha1_signatures` on, and
its anchor is refused with it off, since no RSA key can be generated for a signed zone with `cryptokit`); RFC 5155 appendices A and B (their keys appear to be 512-bit, which `cryptokit`
refuses, so test denial logic apart from signatures); RFC 5702 section 6 (the SHA-512 example only; the SHA-256 one is
a negative test); RFC 6605 section 6; RFC 8080 section 6 with verified erratum 4935. Hostile and wildcard cases need
zones signed in the tests.

## Owner decisions

| Decision | Recommendation |
|---|---|
| Placement | Decided 2026-12-29: the `dnssec` feature of `dnskit` (D22), in place of a separate unpublished crate. Releasing it is still the owner's decision (D20) |
| SHA-1 signatures | Off by default; turning them on is reported as a departure |
| NSEC3 iterations | Compute up to 50, Insecure above for a proof that holds and fits the hash budget (Bogus for a name error from 5461, see Limits). Zero follows RFC 9276 more strictly and loses DANE on zones that do not comply |
| Root anchor | Ship one the caller can replace, checked at each release against IANA's file (RFC 9718) |
| Ed25519, Ed448 | Supported through `cryptokit`; they were Insecure while `cryptokit` lacked them |
| Clock skew | Zero by default, with a setting |
| `smtpkit` | Keep the upstream-AD mode; local validation is opt-in |
