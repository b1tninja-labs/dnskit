# dnskit-tls

DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) for the `dnskit` stub resolver, on `tlskit`. Not published: it
keeps the TLS dependencies out of the `dnskit` library.

    cargo run -p dnskit-tls --bin dnskit-dot -- --pin BASE64 SERVER[:PORT] NAME [NAME...] [--type TYPE] [--sni NAME]
    cargo run -p dnskit-tls --bin dnskit-doh -- --pin BASE64 SERVER[:PORT] NAME [NAME...] [--type TYPE] [--sni NAME] [--path PATH]

The pin is the base64 SHA-256 of the server's public key. From a certificate file:

    openssl x509 -in server.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64

## What both do

* The server must show a pinned key and sign the handshake with it. Otherwise nothing is sent and there is no
  fallback to plain DNS (the Strict profile of RFC 8310 section 5).
* One connection carries every lookup; it is opened again if the server closed it.
* Queries are padded to 128 octets (RFC 8467 section 4.1). Padding travels in the OPT record, so a server without
  EDNS is not used.

## What DNS over HTTPS does

* Each query is a `POST` of `application/dns-message` with DNS ID 0 (RFC 8484 section 4.1), over HTTP/1.1. The path is
  `/dns-query` unless `--path` gives another; `Host` is the `--sni` name, else the address.
* `http/1.1` is offered by ALPN. A server that answers no ALPN is spoken to; one that names another protocol is not.
* Only status 200 with that content type is read, with no content coding and no transfer coding but `chunked`, and no
  more than 65535 octets. Redirects are not followed.
* The `Age` of a response is taken from every TTL in it (RFC 8484 section 5.1).
* A response ended by the close of the connection counts only after `close_notify`.
* A connection with anything waiting on it between lookups is replaced, so that nothing sent early is read as the next
  answer.

It speaks neither HTTP/2, which RFC 8484 section 5.2 recommends as the minimum, nor `GET`. A server that only takes
HTTP/2 cannot be used.

Public resolvers tried by address on 2026-12-13, asking for `example.com`. Cloudflare, Google, AdGuard, OpenDNS,
Control D, CleanBrowsing and NextDNS answered over HTTP/1.1. Quad9 chose `http/1.1` by ALPN and then answered 505, and
Mullvad chose no protocol and gave no HTTP/1.1 response. The pins were read from those same servers, so this shows that
the client interoperates, not that any of them was the server it claimed to be.

## Raw messages, for a validator

`DotClient::exchange` and `DohClient::exchange` take a whole DNS message the caller made and give back the reply as it
came, over the same connection, pins, deadline and reuse as `resolve`. They exist for a validator
(`dnskit::dnssec::Validator`), which builds its own queries (`ValStep::Send`) and checks the replies itself
(`Validation::receive`), so `dnskit-tls` does not depend on it:

    let reply = client.exchange(&message, timeout)?;   // Reply { message, age }
    validation.receive(&mut validator, elapsed, &reply.message);

* Nothing is added to the query, padding included: the validator's stub `Policy` pads (`padding: Some(128)`). A query
  shorter than a header (12 octets) or longer than 65535 octets is refused and nothing is sent.
* A reply has QR set and repeats the query's one question (the name with ASCII case folded). One with no question
  section is taken only with an RCODE other than NOERROR: a server that refuses or cannot read a query may send none
  back (RFC 7858 section 3.3 has the question matched when the response contains one). Read the RCODE before the
  records; `Validation::receive` ignores such a reply, so a lookup that gets nothing else is Indeterminate. When the
  query has no single readable question, only QR is judged.
* Over DoT the reply is the first message that has the query's ID and passes that test; others are passed over until
  the time is up.
* Over DoH the query goes with ID 0 (RFC 8484 section 4.1, so that equal queries are equal to an HTTP cache) and the
  reply, which HTTP pairs with the query and whose ID is whatever the server made of 0, has the query's ID put back.
  Nothing else in it is touched. A response that does not pass the test above is an error at once.
* The TTLs are left as the server sent them, because a validator wants the bytes it was signed over. The `Age` of a DoH
  response (RFC 8484 section 5.1) is in `Reply::age`, 0 over DoT: take it from the lifetime the result is kept for, or
  call `Reply::reduce_ttls` for what `resolve` does.
* `Pin::observe(server, sni, timeout)` connects, checks that the server holds the key it shows and returns its pin,
  for a command line that trusts the first key seen and prints it. A program that pins what it observes is protected
  only against a change after that.

## What neither does

* No certificate chain, host name, expiry or revocation check. The pin is the whole trust decision, so it has to be
  obtained from a source you trust.
* No Ed25519 server keys: RSA, P-256 and P-384 only.

`tlskit` has had no third-party security audit.
