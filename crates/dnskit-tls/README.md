# dnskit-tls

DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484) for the `dnskit` stub resolver, on `tlskit`. Not published: it
keeps the TLS dependencies out of the `dnskit` library.

DNS over HTTPS is a prototype: it depends on `httpkit::client` by an absolute path until `httpkit` is pushed (see
`Cargo.toml`), so it builds on one machine only.

    cargo run -p dnskit-tls --bin dnskit-dot -- --pin BASE64 SERVER[:PORT] NAME [NAME...] [--type TYPE] [--sni NAME]
    cargo run -p dnskit-tls --bin dnskit-doh -- --pin BASE64 SERVER[:PORT] NAME [NAME...] [--type TYPE] [--sni NAME] [--path PATH]

The pin is the base64 SHA-256 of the server's public key. From a certificate file:

    openssl x509 -in server.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64

## What both do

* The server must show a pinned key and sign the handshake with it. Otherwise nothing is sent and there is no
  fallback to plain DNS (the Strict profile of RFC 8310 section 5).
* One connection carries every lookup; it is opened again if the server closed it.
* Queries are padded to 128 octets (RFC 8467 section 4.1).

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

## What neither does

* No certificate chain, host name, expiry or revocation check. The pin is the whole trust decision, so it has to be
  obtained from a source you trust.
* No Ed25519 server keys: RSA, P-256 and P-384 only.

`tlskit` has had no third-party security audit.
