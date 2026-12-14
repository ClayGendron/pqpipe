# Why pqpipe is built this way

## Why it exists

CodeOSX is a Claude client for Macs from Mac OS X 10.0 (2001) onward.
Mac OS X 10.0 to 10.8 cannot reach api.anthropic.com on their own:
their TLS has no TLS 1.2, and the API needs TLS 1.2 or newer. Later systems can
(TLS 1.2 through SecureTransport from 10.9, TLS 1.3 through
Network.framework from 10.14), but only macOS 26 adds post-quantum key
exchange. CodeOSX needed a TLS client it could carry with it that
runs on all of them, is small, and, since it was being written anyway,
protects against record-now-decrypt-later.

pqpipe began as a spike inside CodeOSX, replacing a BearSSL TLS 1.2
engine with a purpose-built TLS 1.3 client, and became its own project
so that other programs can use it.

## A command first, a library second

The main form is a command that relays standard input and output, like
`openssl s_client -quiet` or a TLS netcat. A process boundary is the
simplest interface there is: any language that can start a process and
use pipes gets post-quantum TLS, with no build integration, no ABI and
no shared memory. A crash in pqpipe cannot corrupt the caller. Updating
pqpipe means replacing one file.

The cost is a process per connection and a protocol for status, which
is the `-v` line. That line is kept stable
([CodeOSX interface](../reference/codeosx-interface.md)).

The library, `libpqpipe.a`, is for programs that cannot or would rather
not run a second process. The command is built on the same code.

## Post-quantum first, general-purpose by default

pqpipe offers only TLS 1.3 (no TLS 1.2 or legacy negotiation), sends an
`X25519MLKEM768` key share in its initial ClientHello, and prefers
ChaCha20-Poly1305. For broad interoperability with general HTTPS servers
that have not yet adopted post-quantum key exchange, ChaCha20-Poly1305,
or ECDSA certificates, it also supports:

- **Fallback key exchange via HelloRetryRequest:** `secp384r1`,
  `x25519`, and `secp256r1` (pass `-P` or `PQPIPE_F_STRICT_GROUPS` to
  restrict fallback to `secp384r1` only).
- **Cipher suites:** `TLS_CHACHA20_POLY1305_SHA256` (preferred first,
  fast and constant-time on CPUs without AES instructions),
  `TLS_AES_256_GCM_SHA384`, and `TLS_AES_128_GCM_SHA256` (via BearSSL's
  constant-time bitsliced `aes_ct` and `ghash_ctmul32`).
- **Server signatures:** ECDSA P-256/P-384 and RSA-PSS
  (`rsa_pss_rsae_sha256` and `rsa_pss_rsae_sha384`).

## Borrowed cryptography, own protocol code

pqpipe implements no cryptographic primitive itself.

- **BearSSL 0.6** supplies ChaCha20, Poly1305, AES-CTR (`aes_ct`),
  GHASH (`ctmul32`), GCM, SHA-2, HMAC, X25519, P-256/P-384, ECDSA and
  RSA primitives. It is written in C89-friendly C, constant-time by
  design, small, and runs on 32-bit big-endian PowerPC.
- **mlkem-native** supplies ML-KEM-768. Parts of it are formally
  verified, it has a portable C backend, and it can be built with only
  the functions pqpipe needs (deterministic key generation and
  decapsulation).

Both are vendored unmodified, so they can be compared with upstream at
any time.

pqpipe's own code, about 2,000 lines in `src/tls.c` and `src/x509.c`,
does the framing, key schedule, handshake state machine, RSA-PSS
padding verification, and certificate checks. BearSSL has a TLS engine,
but only up to TLS 1.2. Writing these parts was the price of TLS 1.3.
It is also the main risk: see
[What pqpipe protects against](threat-model.md).

## Size and C89

The binary must stay under 128 KiB, and the code must compile with GCC
2.95 in C89 mode. Both come from CodeOSX's targets: early Mac OS X
systems have little memory and disk, and their compilers predate C99.
`make size` enforces the first; `make warn` (strict `-std=gnu89
-pedantic`) and CI enforce the second.

The same goal explains other choices: `gethostbyname` by default (what
Mac OS X 10.0 has), `select()` for the relay, `cp` and `chmod` instead
of `install` in the Makefile, and no threads.

## A compact trust store

pqpipe embeds 22 long-lived public root certificates (P-384 and
RSA-2048/4096, valid through 2034–2046, no P-256 roots;
[list](../reference/trust-anchors.md)), covering the major public CAs
out of the box without shipping a 150+ root bundle. For sites chaining
to other public CAs, `-S` loads the operating system's CA bundle; for
private or corporate CAs, `-c` / `PQPIPE_CA_FILE` adds any PEM file.

Certificates from `-S` and `-c` add to the embedded roots rather than
replace them, so pointing pqpipe at a corporate CA does not break
connections to public endpoints.

## What was left out, and why

| Feature | Why not |
|---|---|
| Session resumption, 0-RTT | Saves one round trip, adds state, replay risk and code. |
| Client certificates | Not needed for a compact general-purpose client. |
| Revocation (OCSP, CRL) | Needs a second network protocol, and soft-fail revocation checking gives little. |
| Ed25519 / P-521 certificates | Rare on public HTTPS servers; keeps binary size under 128 KiB. |
| IP address certificates | Rare for public servers. `-n` covers the common case. |
