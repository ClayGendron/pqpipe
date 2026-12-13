# pqpipe

A small, zero-dependency TLS 1.3 client with post-quantum hybrid key
exchange (X25519MLKEM768), written in GNU C89 for Mac OS X 10.0 through
current macOS and other POSIX systems.

> **Status: experimental and unreviewed.** About 1,650 lines of new
> security-critical protocol and X.509 code (`src/tls.c`, `src/x509.c`)
> have not had an external review. Do not rely on pqpipe for high-stakes
> use yet. See [SECURITY.md](SECURITY.md) for the review checklist.

pqpipe comes in two forms:

1. **A command.** `pqpipe host[:port]` connects, runs the handshake, and
   relays stdin to the server and the server to stdout as plaintext, like
   `openssl s_client -quiet` or a TLS netcat. Any program that can spawn a
   process and use two pipes gets post-quantum TLS this way.
   CodeOSX, a C89 Claude CLI for Mac OS X 10.0+, is meant to use it like
   that.
2. **A small C library.** `libpqpipe.a` with one public header,
   `src/pqpipe.h`, for programs that link it.

## What it does

| | |
|---|---|
| Protocol | TLS 1.3 only (RFC 8446) |
| Cipher suite | TLS_CHACHA20_POLY1305_SHA256 only |
| Key exchange | **X25519MLKEM768** (0x11EC, draft-ietf-tls-ecdhe-mlkem), the only key share sent; **secp384r1** only if the server asks for it with a HelloRetryRequest. Never P-256 or plain X25519. |
| Server signature | ECDSA P-256/SHA-256 or P-384/SHA-384 (CertificateVerify) |
| Certificate chain | ECDSA P-256/P-384 and RSA PKCS#1 v1.5 (SHA-256/384) signatures; basicConstraints, keyUsage, extKeyUsage, pathLen, validity, dNSName matching with one leading `*.` wildcard, unknown critical extensions rejected |
| Trust anchors | four embedded P-384 roots (GTS Root R3, GTS Root R4, ISRG Root X2, SSL.com TLS ECC Root CA 2022), plus any PEM file you add |
| Primitives | [BearSSL](https://bearssl.org/) 0.6 (ChaCha20, Poly1305, SHA-2, HMAC, X25519, P-256/P-384, ECDSA, RSA) and [mlkem-native](https://github.com/pq-code-package/mlkem-native) v2.1.0 (ML-KEM-768), both vendored |

pqpipe's own code does the protocol framing, key schedule, handshake state
machine and certificate path checks; all cryptographic arithmetic is
BearSSL's or mlkem-native's.

### Threat model

The point is **record-now, decrypt-later**: someone who records your
traffic today and gets a cryptographically relevant quantum computer later
should not be able to decrypt it. The hybrid key exchange is secure if
either X25519 or ML-KEM-768 holds.

Authentication is still **classical**. The certificate chain and the
server's handshake signature use ECDSA P-256/P-384 and RSA PKCS#1, because
the WebPKI has no ML-DSA certificates yet. A future quantum attacker could
impersonate a server in real time, but cannot decrypt sessions recorded
today. When the server cannot do X25519MLKEM768 and asks for secp384r1,
that connection is classical only (`-v` shows which group was used).

## Build

```sh
make            # pqpipe (size-optimised, LTO) and libpqpipe.a
make test       # offline test suite (see Tests)
make size       # prints the binary size, fails above 131072 bytes
sudo make install   # /usr/local/bin/pqpipe, lib/libpqpipe.a, include/pqpipe.h
```

`make install PREFIX=$HOME/.local` installs without sudo; `make uninstall`
removes the files again. On a Mac too old to download from GitHub over
HTTPS, download the source on another computer and copy it over.

Requirements: a C compiler and GNU make (the one macOS ships is fine).
Nothing else; BearSSL and mlkem-native are in `vendor/`.

Options: `make CC=gcc-16`, `make ARCHFLAGS="-arch x86_64
-mmacosx-version-min=10.13"`, `make LTO=0`, `make IPV6=1` (use
`getaddrinfo` for IPv6; the default `gethostbyname` path is IPv4 and is
what Mac OS X 10.0 had).

## Usage

```
pqpipe [-v] [-c CAFILE] [-n NAME] host[:port]
```

| | |
|---|---|
| `host[:port]` | server; port defaults to 443. `[v6addr]:port` with `IPV6=1`. |
| `-v` | print the negotiated group, cipher and certificate chain to stderr |
| `-c CAFILE` | also trust the certificates in this PEM file. They are **added** to the embedded roots (CA certificates become anchors; a non-CA certificate is trusted as a pinned leaf). Default: `$PQPIPE_CA_FILE`, if set. |
| `-n NAME` | server name for SNI and the certificate check (default: host). Needed when host is an IP address. |
| `-V` | print the version |

```sh
printf 'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | pqpipe example.com
```

```
$ printf 'GET / HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n' \
    | pqpipe -v api.anthropic.com
pqpipe: connected to api.anthropic.com:443 (160.79.104.10), name api.anthropic.com
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 3 certificates sent, 2 verified up to anchor "GTS Root R4"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
HTTP/1.1 404 Not Found
...
pqpipe: closed by the server (TCP close after our close_notify)
```

More examples:

```sh
# behind a TLS-intercepting proxy, or with a private CA
pqpipe -c /path/to/corporate-ca.pem internal.example.com

# connect to an address, check the certificate for a name
pqpipe -n www.example.com 203.0.113.7:8443

# interactive: type lines, read replies; Ctrl-D half-closes
pqpipe chat.example.net:6697
```

### Relay and closing

pqpipe relays in both directions with `select()`. When stdin ends it sends
close_notify (TLS 1.3 half-close) and keeps reading until the server
closes.

Many servers (Cloudflare, Google) answer a client's close_notify by
closing TCP without sending their own. pqpipe accepts that as the end of
the session **only after it has sent its close_notify**. Such an end is
not authenticated, so rely on your protocol's own framing (HTTP
Content-Length or chunked encoding) to detect truncation. A TCP close
without close_notify while stdin is still open is an error.

### Exit status

| | |
|---|---|
| 0 | the server sent close_notify, or closed TCP after our close_notify |
| 1 | connection or TLS failure, with one line on stderr: `pqpipe: host:port: certificate expired or not yet valid (check the system clock)`, `certificate not trusted (no path to a trust anchor)`, `certificate does not match the host name`, `server sent fatal alert 40 (handshake_failure)` (usually: no common group or cipher suite), `connection closed without close_notify`, ... |
| 2 | usage or configuration error (bad arguments, unreadable CA file) |

## Library

```c
#include "pqpipe.h"

static pqpipe_conn conn;            /* about 49 KB: static or heap, zeroed */

static int rd(void *io, unsigned char *b, size_t n) { return (int)read(*(int *)io, b, n); }
static int wr(void *io, const unsigned char *b, size_t n) { return (int)write(*(int *)io, b, n); }

int fetch(int fd, const char *host)          /* fd: a connected TCP socket */
{
    char buf[4096];
    int r;
    pqpipe_trust *trust = pqpipe_trust_new(1);   /* the embedded roots */

    r = pqpipe_handshake(&conn, host, rd, wr, &fd, trust, time(NULL));
    if (r != 0) {
        fprintf(stderr, "%s\n", pqpipe_strerror(r));
        return r;
    }
    pqpipe_write(&conn, "GET / HTTP/1.0\r\n\r\n", 18);
    pqpipe_flush(&conn);
    while ((r = pqpipe_read(&conn, buf, sizeof buf)) > 0)
        fwrite(buf, 1, r, stdout);
    pqpipe_close_notify(&conn);
    pqpipe_trust_free(trust);
    return r;                       /* 0: close_notify received */
}
```

Link with `libpqpipe.a`; no other library and no BearSSL headers are
needed. `tests/libcheck.c` is a complete program built exactly that way
(strict `-std=c89`, public header only).

| Function | |
|---|---|
| `pqpipe_trust_new(with_embedded)` | trust store with the embedded roots (or empty) |
| `pqpipe_trust_add_pem_file(t, path, err, n)` | add a PEM file; returns the count added or -1 |
| `pqpipe_trust_add_der(t, der, len)` | add one DER certificate |
| `pqpipe_trust_count(t)`, `pqpipe_trust_free(t)` | |
| `pqpipe_handshake(c, host, rd, wr, io, trust, now)` | full handshake on a zeroed `pqpipe_conn`; 0 or `PQPIPE_E_*` |
| `pqpipe_write`, `pqpipe_flush` | buffered writes, sent as records of up to 16 KB |
| `pqpipe_read(c, buf, len)` | bytes, 0 at close_notify, `PQPIPE_E_WANT` (non-blocking, try later) or an error |
| `pqpipe_pending(c)` | decrypted bytes ready without I/O |
| `pqpipe_close_notify(c)` | flush, send close_notify, keep reading |
| `pqpipe_idle(c)` | 1 if open with nothing buffered |
| `pqpipe_strerror`, `pqpipe_alert_name`, `pqpipe_group_name` | messages |
| `c->info` | after the handshake: group, cipher, signature scheme, leaf size, chain length, anchor name |

The handshake needs blocking I/O. Afterwards the read callback may return
`PQPIPE_WOULDBLOCK` for a non-blocking socket; `pqpipe_read` then returns
`PQPIPE_E_WANT` and keeps its state, so a `select()` loop works (see
`src/main.c`). One `pqpipe_conn` must not be used from two threads at
once; separate connections are independent.

All non-static symbols in `libpqpipe.a` are `pqpipe_*`, `pqp_*` or
BearSSL's `br_*`. If your program links its own BearSSL, link only one
copy, of version 0.6.

## Sizes

Measured on macOS 26.5 (arm64), from `make`:

| Build | Binary |
|---|---|
| arm64, Apple clang 17, `-Oz` + LTO | 79,064 bytes |
| x86_64, Apple clang 17, `-mmacosx-version-min=10.13` (size only) | 66,560 bytes |
| arm64, GCC 16.1 (`make CC=gcc-16`) | 95,016 bytes |
| `libpqpipe.a` (arm64, no LTO) | 94,928 bytes |

The size limit enforced by `make size` is 131,072 bytes. A connection
needs about 49 KB of buffers (`pqpipe_conn`); the command's maximum
resident set size for one HTTPS request was 2.0 MB on macOS, most of it
the system's own libraries.

## Platforms

| | |
|---|---|
| Verified | macOS 26.5 on arm64: builds with Apple clang 17 and GCC 16, all tests pass. x86_64: builds and links with `-mmacosx-version-min=10.13` (not run). |
| Intended, **not yet verified** | Mac OS X 10.0 through 10.12, PowerPC and i386, old GCC (2.95, 3.x, 4.0), Linux and the BSDs. The code is C89 and uses only calls Mac OS X 10.0 had (`gethostbyname`, `select`, `fcntl`, `read`/`write`, `/dev/urandom`), but nothing has been compiled or run on PowerPC or with an old GCC yet. |

## Known limits

- **No RSA-PSS**, so TLS 1.3 servers whose certificate has an RSA key
  fail (RSA *signatures in the chain* are fine). Some servers then send
  an alert, others something unparseable (www.mozilla.org: protocol
  error).
- **ChaCha20-Poly1305 only.** Servers must enable
  TLS_CHACHA20_POLY1305_SHA256.
- **Key exchange: X25519MLKEM768 or secp384r1 only.** Servers with
  neither refuse the handshake (`alert 40 (handshake_failure)`).
- **Four embedded roots.** Sites under other roots need `-c` with their
  root or a CA bundle.
- No session resumption, no 0-RTT, no client certificates, no ALPN, no
  OCSP/CRL revocation checks, no iPAddress certificates.
- Handshake messages up to 16 KB; at most 8 certificates of a chain are
  considered, in the order sent.
- No connect or read timeouts in the command.
- IPv4 only unless built with `IPV6=1`.

## Tests

`make test` (offline, about 30 s) runs:

- ML-KEM-768 known answers through pqpipe's own build of mlkem-native,
  and upstream's unmodified `gen_KAT` (100 vectors), whose output must
  hash to the `kat-sha256` in mlkem-native's `META.yml`;
- unit tests of the trust store, names and connection states, the library
  linked from outside (`tests/libcheck.c`), anchor regeneration,
  command-line errors;
- against a local `openssl s_server` (OpenSSL 3.5+): X25519MLKEM768,
  secp384r1 via HelloRetryRequest, refusal of P-256-only, X25519-only,
  TLS 1.2-only, RSA-certificate and AES-only servers, wrong name,
  untrusted root, `PQPIPE_CA_FILE`, half-close, interactive relay, 3 MB
  download, 2 MB upload, KeyUpdate, fault injection, and 17 record-level
  man-in-the-middle runs (`tests/mitm.py`: tampered, dropped, duplicated
  and truncated records, a forged HelloRetryRequest, downgrade attempts);
- the 31-case X.509 matrix (`tests/pki_matrix.sh`) against a Python `ssl`
  server.

The test PKI is generated at run time into a temporary directory
(`tests/mkpki.sh`); no key or generated certificate is in the repository.

`make test-net` checks real servers: api.anthropic.com (X25519MLKEM768),
example.com, Let's Encrypt's test sites (valid, expired, untrusted root),
a wrong certificate name and a wrong SNI.

`make fuzz` builds three fuzz targets with ASan and UBSan and a portable
coverage-guided driver (no libFuzzer needed); `make fuzz-run FUZZ_TIME=60`
runs each. It uses Homebrew GCC when present: Apple clang 17's ASan
runtime hangs at startup on macOS 26. See `fuzz/`.

## Layout

```
src/            pqpipe.h (public), tls.c, x509.c, anchors.c, mlkem768.c, main.c
vendor/         bearssl/ (BearSSL 0.6, trimmed), mlkem-native/ (v2.1.0)
anchors/        the four embedded root certificates (PEM)
scripts/        gen_anchors.py: anchors/*.pem -> src/anchors_data.h (make anchors)
tests/          run.sh (make test), net.sh (make test-net), helpers
fuzz/           fuzz targets, portable driver, seed corpora
```

## Credits and licenses

pqpipe is MIT-licensed (see [LICENSE](LICENSE)), Copyright (c) 2026 Clay
Gendron.

- **BearSSL** 0.6 by Thomas Pornin, MIT license
  (`vendor/bearssl/LICENSE.txt`). Trimmed to the 38 source files pqpipe
  links, otherwise unmodified (`vendor/bearssl/VENDORED.txt`).
- **mlkem-native** v2.1.0 by the PQ Code Package project, Apache-2.0 OR
  ISC OR MIT (`vendor/mlkem-native/LICENSE`). Portable C sources,
  unmodified (`vendor/mlkem-native/VENDORED.txt`).
- The embedded trust anchors are the public root certificates of Google
  Trust Services, ISRG (Let's Encrypt) and SSL.com (`anchors/`).
- pqpipe started as a spike inside CodeOSX, replacing its BearSSL TLS 1.2
  engine with a purpose-built TLS 1.3 client.
