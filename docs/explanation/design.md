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

## One of everything

pqpipe offers exactly one version (TLS 1.3), one cipher suite
(ChaCha20-Poly1305), one key share (X25519MLKEM768) with one fallback
(secp384r1), and two server signature schemes (ECDSA P-256 and P-384).

- Less code: no negotiation logic, no unused ciphers, no legacy
  protocol paths. Most past TLS vulnerabilities lived in code like
  that.
- ChaCha20-Poly1305 is fast and constant-time in plain C on any CPU,
  including a 2001 PowerPC without AES instructions. AES in portable C
  is either slow or leaks timing.
- Offering only the hybrid means a server either does post-quantum key
  exchange or explicitly asks for P-384. There is no silent downgrade to
  X25519 or P-256.

The price is compatibility. Servers without ChaCha20-Poly1305, without
either group, or with RSA certificates (which need RSA-PSS, not
implemented) cannot be reached. For CodeOSX's one server that is fine;
for general browsing it would not be.

## Borrowed cryptography, own protocol code

pqpipe implements no cryptographic primitive itself.

- **BearSSL 0.6** supplies ChaCha20, Poly1305, SHA-2, HMAC, X25519,
  P-256/P-384, ECDSA and RSA verification. It is written in C89-friendly
  C, constant-time by design, small, and runs on 32-bit big-endian
  PowerPC.
- **mlkem-native** supplies ML-KEM-768. Parts of it are formally
  verified, it has a portable C backend, and it can be built with only
  the functions pqpipe needs (deterministic key generation and
  decapsulation).

Both are vendored unmodified, so they can be compared with upstream at
any time.

pqpipe's own code, about 1,850 lines in `src/tls.c` and `src/x509.c`,
does the framing, key schedule, handshake state machine and certificate
checks. BearSSL has a TLS engine, but only up to TLS 1.2. Writing these
parts was the price of TLS 1.3. It is also the
main risk: see [What pqpipe protects against](threat-model.md).

## Size and C89

The binary must stay under 128 KiB, and the code must compile with GCC
2.95 in C89 mode. Both come from CodeOSX's targets: early Mac OS X
systems have little memory and disk, and their compilers predate C99.
`make size` enforces the first; `make warn` (strict `-std=gnu89
-pedantic`) and CI enforce the second. With Apple clang and link-time
optimisation, the command is about 79 KB today.

The same goal explains other choices: `gethostbyname` by default (what
Mac OS X 10.0 has), `select()` for the relay, `cp` and `chmod` instead
of `install` in the Makefile, and no threads.

## A small trust store

pqpipe embeds four root certificates, not a full bundle. A full bundle
of well over a hundred roots would add tens of kilobytes, and would go
stale on systems that are never updated. The four roots cover api.anthropic.com and a few
large sites, and all have P-384 keys, valid until 2036 or later
([list](../reference/trust-anchors.md)). Anything else is one `-c` or
`PQPIPE_CA_FILE` away.

Certificates from `-c` add to the embedded roots rather than replace
them, so that pointing pqpipe at a corporate CA does not break its
connection to api.anthropic.com.

## What was left out, and why

| Feature | Why not |
|---|---|
| Session resumption, 0-RTT | Saves one round trip, adds state, replay risk and code. |
| Client certificates | Not needed by CodeOSX. |
| Revocation (OCSP, CRL) | Needs a second network protocol, and soft-fail revocation checking gives little. |
| RSA-PSS | Would allow RSA server certificates; adds code and is slow on old CPUs. A candidate if needed. |
| IP address certificates | Rare for public servers. `-n` covers the common case. |
| Timeouts in the command | The caller (CodeOSX) owns timeouts and kills pqpipe when it gives up. |
