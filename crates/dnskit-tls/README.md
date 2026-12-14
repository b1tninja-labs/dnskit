# dnskit-tls

DNS over TLS (RFC 7858) for the `dnskit` stub resolver, on `tlskit`. Not published: it keeps the TLS dependencies out
of the `dnskit` library.

    cargo run -p dnskit-tls -- --pin BASE64 SERVER[:PORT] NAME [NAME...] [--type TYPE] [--sni NAME]

The pin is the base64 SHA-256 of the server's public key. From a certificate file:

    openssl x509 -in server.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64

## What it does

* The server must show a pinned key and sign the handshake with it. Otherwise nothing is sent and there is no
  fallback to plain DNS (the Strict profile of RFC 8310 section 5).
* One connection carries every lookup; it is opened again if the server closed it.
* Queries are padded to 128 octets (RFC 8467 section 4.1).

## What it does not do

* No certificate chain, host name, expiry or revocation check. The pin is the whole trust decision, so it has to be
  obtained from a source you trust.
* No Ed25519 server keys: RSA, P-256 and P-384 only.

`tlskit` has had no third-party security audit.
