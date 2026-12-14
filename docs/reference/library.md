# Library reference

`libpqpipe.a` and its one header, `pqpipe.h` (`src/pqpipe.h`, installed
as `PREFIX/include/pqpipe.h`). Everything here is taken from that header
and from `src/tls.c` and `src/anchors.c`. `make test` checks that every
constant and function in the header appears on this page.

- C89. The header compiles with `-std=c89 -pedantic` and includes only
  `<stddef.h>` and `<time.h>`. It has `extern "C"` guards for C++.
- Link with `libpqpipe.a` alone. No BearSSL header is needed.
- Every non-static symbol in the archive starts with `pqpipe_`, `pqp_` or
  BearSSL's `br_`. If your program links its own BearSSL, link only one
  copy, of version 0.6.
- Errors are negative `int` codes; 0 means success.

Example program: [`examples/fetch.c`](../../examples/fetch.c).

## Version

| Macro | Value |
|---|---|
| `PQPIPE_VERSION` | `"0.1.0-dev"` |

## Error codes

All negative.

| Macro | Value | Meaning (`pqpipe_strerror`) |
|---|---|---|
| `PQPIPE_E_IO` | -1 | I/O callback failed, or the call is not allowed in this state (write after close_notify, close_notify before the handshake). "I/O error". |
| `PQPIPE_E_EOF` | -2 | The read callback returned 0 (TCP end) without a close_notify. "connection closed without close_notify". |
| `PQPIPE_E_PROTO` | -3 | Malformed or unexpected message. |
| `PQPIPE_E_MAC` | -4 | A record failed authentication. |
| `PQPIPE_E_ALGO` | -5 | No common version, cipher suite or group; or the server chose something not offered; or the key exchange failed. |
| `PQPIPE_E_SIG` | -6 | Server CertificateVerify signature invalid. |
| `PQPIPE_E_FINISHED` | -7 | Server Finished does not match the transcript. |
| `PQPIPE_E_RANDOM` | -8 | `/dev/urandom` cannot be read. |
| `PQPIPE_E_WANT` | -9 | Non-blocking read: no data yet. Not an error; call again later. |
| `PQPIPE_E_KEYTYPE` | -10 | Server certificate key type is not supported (ECDSA P-256/P-384 or RSA 2048–4096). |
| `PQPIPE_E_X509` | -16 | Base of the certificate errors. Never returned itself. |
| `PQPIPE_E_X509_BAD` | -17 | Certificate malformed, unsupported, or violates a constraint. |
| `PQPIPE_E_X509_EXPIRED` | -18 | A certificate is outside its validity period. |
| `PQPIPE_E_X509_UNTRUSTED` | -19 | No path to a trust anchor. |
| `PQPIPE_E_X509_NAME` | -20 | Host name not in the certificate. |
| `PQPIPE_E_ALERT` | -256 | The server sent a fatal alert. The code is `PQPIPE_E_ALERT - description`, so `PQPIPE_E_ALERT - err` is the alert number (for example -296 is alert 40). Test with `err <= PQPIPE_E_ALERT`. |

## Other constants

| Macro | Value | Meaning |
|---|---|---|
| `PQPIPE_GROUP_X25519MLKEM768` | `0x11EC` | Hybrid post-quantum group (key share sent in initial ClientHello). |
| `PQPIPE_GROUP_SECP384R1` | `0x0018` | Classical fallback group via HelloRetryRequest. |
| `PQPIPE_GROUP_X25519` | `0x001D` | Classical fallback group via HelloRetryRequest (omitted with `PQPIPE_F_STRICT_GROUPS`). |
| `PQPIPE_GROUP_SECP256R1` | `0x0017` | Classical fallback group via HelloRetryRequest (omitted with `PQPIPE_F_STRICT_GROUPS`). |
| `PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256` | `0x1303` | Preferred cipher suite (ChaCha20-Poly1305, SHA-256). |
| `PQPIPE_CIPHER_AES_256_GCM_SHA384` | `0x1302` | AES-256-GCM with SHA-384 key schedule and transcript. |
| `PQPIPE_CIPHER_AES_128_GCM_SHA256` | `0x1301` | AES-128-GCM with SHA-256 key schedule and transcript. |
| `PQPIPE_F_STRICT_GROUPS` | `1u` | Flag for `pqpipe_handshake_opts()`: offer only `X25519MLKEM768` and `secp384r1`. |
| `PQPIPE_WOULDBLOCK` | -2 | Return value for a read callback with no data on a non-blocking socket (after the handshake only). |
| `PQPIPE_REC_MAX` | 16640 | Largest TLSCiphertext fragment accepted (2^14 + 256). |
| `PQPIPE_HS_MAX` | 16384 | Largest handshake message accepted, header included. |

## Types

### `pqpipe_read_fn`, `pqpipe_write_fn`

```c
typedef int (*pqpipe_read_fn)(void *io, unsigned char *buf, size_t len);
typedef int (*pqpipe_write_fn)(void *io, const unsigned char *buf, size_t len);
```

Your I/O callbacks. `io` is the pointer you pass to `pqpipe_handshake`.

- Read: return the number of bytes read (1 to `len`), 0 at end of
  stream, -1 on error. After the handshake it may also return
  `PQPIPE_WOULDBLOCK`.
- Write: return the number of bytes written (1 to `len`). A short write
  is fine: pqpipe calls again for the rest. 0 or a negative value is an
  error (`PQPIPE_E_IO`).
- Retry `EINTR` yourself.

### `pqpipe_trust`

Opaque trust store. Create it with `pqpipe_trust_new`, free it with
`pqpipe_trust_free`.

### `pqpipe_info`

Filled in by a successful handshake, in `pqpipe_conn.info`. All fields
are zero before.

| Field | Meaning |
|---|---|
| `unsigned group` | `PQPIPE_GROUP_X25519MLKEM768`, `PQPIPE_GROUP_SECP384R1`, `PQPIPE_GROUP_X25519`, or `PQPIPE_GROUP_SECP256R1`. |
| `unsigned cipher` | `PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256`, `PQPIPE_CIPHER_AES_256_GCM_SHA384`, or `PQPIPE_CIPHER_AES_128_GCM_SHA256`. |
| `unsigned sig_scheme` | CertificateVerify scheme: `0x0403` (`ecdsa_secp256r1_sha256`), `0x0503` (`ecdsa_secp384r1_sha384`), `0x0804` (`rsa_pss_rsae_sha256`), or `0x0805` (`rsa_pss_rsae_sha384`). |
| `unsigned leaf_bits` | Leaf key size in bits (256 or 384 for ECDSA; 2048 to 4096 for RSA). |
| `unsigned chain_len` | Certificates the server sent. |
| `unsigned path_len` | Certificates used up to the trust anchor, leaf included. |
| `char anchor_cn[64]` | Common name of the trust anchor, NUL-terminated, non-printable bytes as `?`; `""` if it has none. |

### `pqpipe_conn`

One connection: about 49 KB, almost all of it three buffers (`in`,
`out`, `hs`). Make it static or allocate it; do not put it on a small
stack. Cleared at the start of `pqpipe_handshake`. Only `info` is
public; `err` holds the first fatal error. The other fields are private
and may change.

## Trust store

### `pqpipe_trust_new`

```c
pqpipe_trust *pqpipe_trust_new(int with_embedded);
```

New trust store. With `with_embedded` non-zero it holds the 22 embedded
roots ([list](trust-anchors.md)); otherwise it is empty. Returns NULL
if out of memory. The embedded entries point at static data; no copy is
made.

### `pqpipe_trust_add_pem_file`

```c
int pqpipe_trust_add_pem_file(pqpipe_trust *trust, const char *path,
                              char *err, size_t err_size);
```

Reads every `-----BEGIN CERTIFICATE-----` (or `X509 CERTIFICATE`) block
of a PEM file (at most 1 MB per certificate). Other PEM objects and
blocks with bad base64 are skipped. Each certificate that parses is
added: a CA certificate becomes a trust anchor, a non-CA certificate a
pinned leaf (exact DER SHA-256 match). Only ECDSA P-256, P-384 and RSA
(2048–4096 bit, odd exponent `3 <= e < 2^32`) keys are accepted.

Returns the number added (> 0), or -1 with a NUL-terminated message in
`err` (`cannot open CA file PATH` or `no usable certificates in CA file
PATH`) if `err != NULL` and `err_size > 0`. The file is read one line
and one certificate at a time.

### `pqpipe_trust_add_system`

```c
int pqpipe_trust_add_system(pqpipe_trust *trust, char *err, size_t err_size);
```

Tries standard POSIX CA bundle paths (`/etc/ssl/cert.pem`,
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
`/etc/ssl/ca-bundle.pem`, `/usr/local/share/certs/ca-root-nss.crt`) and
adds every usable certificate from the first bundle that loads. Returns
the number added (> 0), or -1 with `cannot load system CA bundle` in
`err` if none could be loaded.

### `pqpipe_trust_add_der`

```c
int pqpipe_trust_add_der(pqpipe_trust *trust, const unsigned char *der,
                         size_t len);
```

Adds one DER certificate (copied). 0, or -1 if it does not parse or
memory runs out.

### `pqpipe_trust_count`

```c
size_t pqpipe_trust_count(const pqpipe_trust *trust);
```

Number of entries; 0 for NULL.

### `pqpipe_trust_free`

```c
void pqpipe_trust_free(pqpipe_trust *trust);
```

Frees the store and every copy it made. NULL is allowed. Do not free a
store while a handshake uses it.

## Connection

### `pqpipe_handshake`

```c
int pqpipe_handshake(pqpipe_conn *c, const char *host, pqpipe_read_fn rd,
                     pqpipe_write_fn wr, void *io, const pqpipe_trust *trust,
                     time_t now);
```

Equivalent to `pqpipe_handshake_opts(c, host, rd, wr, io, trust, now, 0)`.

### `pqpipe_handshake_opts`

```c
int pqpipe_handshake_opts(pqpipe_conn *c, const char *host, pqpipe_read_fn rd,
                          pqpipe_write_fn wr, void *io,
                          const pqpipe_trust *trust, time_t now,
                          unsigned flags);
```

Clears `c` and runs the whole TLS 1.3 handshake.

- `host`: server name for SNI and the certificate check, 1 to 253 bytes,
  not an IP address literal (IP SANs are not supported).
- `rd`, `wr`, `io`: your callbacks and their argument. The handshake
  needs blocking I/O: `PQPIPE_WOULDBLOCK` during the handshake is an I/O
  error.
- `trust`: read only; it must stay valid during the call. NULL means no
  anchors (every chain fails).
- `now`: current time in seconds since 1970, used for certificate
  validity. Usually `time(NULL)`. Negative values fail.
- `flags`: bitmask of `PQPIPE_F_*` flags (`0` for default general-purpose
  group fallback, or `PQPIPE_F_STRICT_GROUPS` for `X25519MLKEM768` and
  `secp384r1` only). Unknown flag bits fail with `PQPIPE_E_PROTO`.

Returns 0, or a `PQPIPE_E_*` code. On failure pqpipe sends the server a
fatal alert where it helps (not for I/O errors or after a received
alert), wipes connection keys, and marks the connection dead: every
later call returns the same code.

Blocking: reads until the server's Finished arrives. Stack: about 24 KB
([sizes](sizes.md)).

### `pqpipe_write`

```c
int pqpipe_write(pqpipe_conn *c, const void *data, size_t len);
```

Buffers `data`. Each full 16,384-byte record is encrypted and sent at
once; the rest waits for `pqpipe_flush`. Returns 0 or a `PQPIPE_E_*`
code. `PQPIPE_E_IO` before the handshake or after `pqpipe_close_notify`
(writes remain permitted after the peer's `close_notify` until ours is
sent). Blocks while the write callback blocks.

### `pqpipe_flush`

```c
int pqpipe_flush(pqpipe_conn *c);
```

Sends what `pqpipe_write` buffered, as one record. 0 or a `PQPIPE_E_*`
code.

### `pqpipe_read`

```c
int pqpipe_read(pqpipe_conn *c, void *buf, size_t len);
```

Returns:

- `> 0`: that many bytes of application data were copied to `buf`;
- `0`: the server sent close_notify (and every later call returns 0);
- `PQPIPE_E_WANT`: the read callback returned `PQPIPE_WOULDBLOCK` (or
  `len == 0` on an open connection); any partial record is kept; call
  again when the socket is readable;
- another `PQPIPE_E_*` code: the connection failed. `PQPIPE_E_EOF`
  means TCP ended without close_notify. Before the handshake:
  `PQPIPE_E_IO`.

It handles post-handshake messages on the way: NewSessionTicket is
ignored; KeyUpdate updates the read key and, if the server asks, sends a
KeyUpdate and updates the write key (flushing buffered data first). More
than 32 consecutive non-data records (empty records, tickets, or
KeyUpdates) fail with `PQPIPE_E_PROTO`.

### `pqpipe_pending`

```c
size_t pqpipe_pending(const pqpipe_conn *c);
```

Decrypted bytes that `pqpipe_read` can return without calling the read
callback. Use it before waiting in `select()`.

### `pqpipe_close_notify`

```c
int pqpipe_close_notify(pqpipe_conn *c);
```

Flushes buffered data, sends close_notify, and wipes the write keys.
After it you cannot write, but you can still read until the server
closes (TLS 1.3 half-close). Calling it again returns 0. `PQPIPE_E_IO`
before the handshake. It never closes your socket.

### `pqpipe_idle`

```c
int pqpipe_idle(const pqpipe_conn *c);
```

1 if the connection is open and nothing is buffered in either direction
(no unread plaintext, no partial record, no unsent data); else 0.

### `pqpipe_zero`

```c
void pqpipe_zero(pqpipe_conn *c);
```

Wipes all keys, secrets and buffers in `c` using a non-elidable volatile
loop. NULL is allowed. Call this after you finish using a connection.

## Names

### `pqpipe_strerror`

```c
const char *pqpipe_strerror(int err);
```

Short English text for a code: `"success"` for 0, `"fatal alert from
the server"` for any alert code, `"unknown error"` for unknown codes.
Static strings.

### `pqpipe_alert_name`

```c
const char *pqpipe_alert_name(int desc);
```

Name of a TLS alert description (`40` gives `"handshake_failure"`), or
`"unknown"`.

### `pqpipe_group_name`

```c
const char *pqpipe_group_name(unsigned group);
```

`"X25519MLKEM768"`, `"secp384r1"`, `"x25519"`, `"secp256r1"` or
`"unknown"`.

### `pqpipe_cipher_name`

```c
const char *pqpipe_cipher_name(unsigned cipher);
```

`"TLS_CHACHA20_POLY1305_SHA256"`, `"TLS_AES_256_GCM_SHA384"`,
`"TLS_AES_128_GCM_SHA256"` or `"unknown"`.

### `pqpipe_sig_name`

```c
const char *pqpipe_sig_name(unsigned scheme);
```

`"ecdsa_secp256r1_sha256"`, `"ecdsa_secp384r1_sha384"`,
`"rsa_pss_rsae_sha256"`, `"rsa_pss_rsae_sha384"` or `"unknown"`.

## Threads

The library has no global state in release builds. One `pqpipe_conn`
must not be used from two threads at once. Separate connections are
independent. A trust store may be shared by handshakes in several
threads as long as nothing is added to it meanwhile.

## Non-blocking use

The handshake needs blocking I/O. Afterwards you may switch the socket
to non-blocking mode and have the read callback return
`PQPIPE_WOULDBLOCK` on `EAGAIN`. Then:

1. call `pqpipe_read` until it returns `PQPIPE_E_WANT`;
2. wait in `select()` for the socket (and your other inputs);
3. repeat.

`src/main.c` (`relay`) does exactly this. Writes stay blocking: make the
write callback wait for writability itself, as `sock_wr` in
`src/main.c` does.

## Memory

| Item | Size |
|---|---|
| `pqpipe_conn` | about 49 KB (64-bit) |
| Trust store | one `malloc` for the store, an anchor array (16 entries, doubled when full), and copies of the DN and key of each added certificate |
| PEM loading | one certificate's DER at a time (buffer starts at 2 KB) |
| Handshake stack | about 24 KB |

Nothing else is allocated.
