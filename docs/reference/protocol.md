# Protocol profile

What pqpipe's TLS client sends, accepts and refuses. Source:
`src/tls.c`. Section numbers refer to RFC 8446 (TLS 1.3); the hybrid
group is RFC 10024 (formerly draft-ietf-tls-ecdhe-mlkem).

## Summary

| Item | Value |
|---|---|
| Version | TLS 1.3 only (0x0304). A TLS 1.2 ServerHello is refused. |
| Cipher suites | `TLS_CHACHA20_POLY1305_SHA256` (0x1303, preferred), `TLS_AES_256_GCM_SHA384` (0x1302), `TLS_AES_128_GCM_SHA256` (0x1301) |
| Key exchange | `X25519MLKEM768` (0x11EC) key share in the first ClientHello; HelloRetryRequest fallback to `secp384r1` (0x0018), `x25519` (0x001D), or `secp256r1` (0x0017) (or `secp384r1` only with `-P` / `PQPIPE_F_STRICT_GROUPS`), plus cookie-only HelloRetryRequest |
| Never offered | TLS 1.2 or earlier, P-521 or FFDHE groups, PSK, 0-RTT |
| Server signature (CertificateVerify) | `ecdsa_secp256r1_sha256` (0x0403), `ecdsa_secp384r1_sha384` (0x0503), `rsa_pss_rsae_sha256` (0x0804), `rsa_pss_rsae_sha384` (0x0805) |
| Chain signatures | ECDSA P-256/P-384 with SHA-256/384, RSA PKCS#1 v1.5 with SHA-256/384 ([certificate rules](certificates.md)) |
| Client authentication | not supported |
| Middlebox compatibility mode | yes (32-byte session id, dummy ChangeCipherSpec) |

## ClientHello

One ClientHello (two after a HelloRetryRequest), built in `build_ch`:

| Field | Value |
|---|---|
| legacy_version | 0x0303 |
| random | 32 bytes from `getrandom(2)` / `/dev/urandom` |
| legacy_session_id | 32 random bytes |
| cipher_suites | 0x1303, 0x1302, 0x1301 |
| legacy_compression_methods | null only |

Extensions, in this order:

| Extension | Content |
|---|---|
| server_name (0) | one host_name: the server name (1 to 253 bytes) |
| supported_groups (10) | `0x11EC, 0x0018, 0x001D, 0x0017` by default; `0x11EC, 0x0018` with `-P` / `PQPIPE_F_STRICT_GROUPS` |
| signature_algorithms (13) | `0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501` (the RSA PKCS#1 entries are for certificates in the chain only and are rejected in CertificateVerify; no `signature_algorithms_cert` is sent) |
| supported_versions (43) | 0x0304 |
| key_share (51) | one entry: `X25519MLKEM768`, 1216 bytes (ML-KEM-768 encapsulation key, 1184 bytes, then X25519 public key, 32 bytes); or, in the second ClientHello, the group chosen by HelloRetryRequest (`secp384r1` 97 bytes, `x25519` 32 bytes, `secp256r1` 65 bytes, or the same `X25519MLKEM768` share on a cookie-only HelloRetryRequest) |
| cookie (44) | second ClientHello only, if the HelloRetryRequest had one: echoed unchanged |

No other extension is sent: no ALPN, no session tickets, no PSK, no
early data, no status_request, no padding, no GREASE.

The second ClientHello keeps the same random and session id, replaces
the key share when the HelloRetryRequest selected another group, and
adds any cookie extension.

## ServerHello

pqpipe requires:

- legacy_version equal to 0x0303;
- legacy_session_id_echo equal to the 32 bytes it sent;
- cipher_suite equal to one of `0x1303`, `0x1302`, `0x1301` (and, after
  a HelloRetryRequest, equal to the suite chosen in the HelloRetryRequest)
  and null compression;
- supported_versions with 0x0304;
- key_share with the offered group and a share of exactly the right
  size: 1120 bytes for `X25519MLKEM768` (ML-KEM ciphertext, 1088 bytes,
  then X25519 public key, 32 bytes), 97 bytes for `secp384r1`, 32 bytes
  for `x25519`, 65 bytes for `secp256r1`;
- no unknown or duplicate extensions;
- the ServerHello to end with its record (no further handshake bytes in
  the same record).

A failure of the first four checks, or a missing supported_versions,
gives `PQPIPE_E_ALGO` (this is how a TLS 1.2 server shows up). Unknown
or duplicate extensions, or a cipher suite change after
HelloRetryRequest, give `PQPIPE_E_PROTO`.

## HelloRetryRequest

A ServerHello whose random is SHA-256("HelloRetryRequest") is a
HelloRetryRequest. pqpipe accepts at most one, and only if:

- its cipher suite is one of `0x1303`, `0x1302`, `0x1301`;
- it either requests a supported fallback group not already sent in
  ClientHello1 (`secp384r1`, or also `x25519`/`secp256r1` unless `-P` /
  `PQPIPE_F_STRICT_GROUPS` is active), or omits `key_share` while
  supplying a `cookie` extension (cookie-only HRR, resending the
  `X25519MLKEM768` share). An HRR with neither a new group nor a cookie,
  or asking for `X25519MLKEM768`, gives `PQPIPE_E_PROTO`; an unoffered
  group gives `PQPIPE_E_ALGO`;
- a cookie, if present, is 3 to 4096 bytes with valid internal 2-byte
  length framing (`length == ext_len - 2`);
- supported_versions is 0x0304; no unknown or duplicate extensions.

A second HelloRetryRequest gives `PQPIPE_E_PROTO`. The transcript starts
again with `message_hash(ClientHello1)` using the cipher suite's hash
(SHA-256 or SHA-384) as in section 4.4.1. At most two unencrypted dummy
ChangeCipherSpec records are accepted across the handshake.

## Key exchange

- `X25519MLKEM768`: shared secret = ML-KEM-768 shared secret (32 bytes)
  then X25519 shared secret (32 bytes), 64 bytes (RFC 10024). ML-KEM
  decapsulation uses implicit rejection. An all-zero X25519 result is
  refused (section 7.4.2).
- `secp384r1` / `secp256r1`: the X coordinate of the shared point (48 or
  32 bytes). The peer point is validated by BearSSL's `mul`. The private
  scalar is below the group order (top bit cleared, low bit set, as
  BearSSL does).
- `x25519`: 32-byte shared secret; an all-zero result is refused
  (section 7.4.2).
- Randomness: 208 bytes per handshake from Linux `getrandom(2)` (where
  available) or `/dev/urandom` (`O_CLOEXEC`, `EINTR`-retried). If it
  cannot be read the handshake fails with `PQPIPE_E_RANDOM`.
- Secrets wiped after use (via a non-elidable volatile wipe on every
  exit path, including errors): ML-KEM decapsulation key, key shares,
  random coins, shared secret, handshake and master secrets, traffic
  secrets, nonces, AES/GCM contexts, and BearSSL SHA-2/HMAC contexts.
  `pqpipe_zero()` wipes a finished `pqpipe_conn`.

## Key schedule

Section 7.1 with SHA-256 (`0x1303`, `0x1301`) or SHA-384 (`0x1302`) and
no PSK. Both SHA-256 and SHA-384 hash ClientHello1 so the active
transcript hash is selected once the server picks the cipher suite.

## Encrypted handshake

After the ServerHello, pqpipe expects in order:

| Message | Rules |
|---|---|
| EncryptedExtensions | only empty server_name (0) and well-formed supported_groups (10), without duplicates; anything else is `PQPIPE_E_PROTO` |
| Certificate | empty certificate_request_context; up to 8 certificates passed to the verifier, the rest ignored (but counted); per-certificate extensions must be empty; at least one certificate |
| CertificateVerify | scheme must match the leaf key type (and curve for ECDSA); signature over 64 spaces, `"TLS 1.3, server CertificateVerify"`, `0x00`, transcript hash (32 or 48 bytes) |
| Finished | 32- or 48-byte HMAC compared in constant time |

A CertificateRequest is refused (`PQPIPE_E_PROTO`). A leaf certificate
whose key is neither ECDSA P-256/P-384 nor RSA 2048–4096 gives
`PQPIPE_E_KEYTYPE`.

Then pqpipe sends a dummy ChangeCipherSpec and its Finished, and
installs the application traffic keys. Keys change only at record
boundaries: handshake data left in the buffer when a key changes is
`PQPIPE_E_PROTO`.

## Records

| Rule | Value |
|---|---|
| Record header version | major byte must be 3; minor ignored |
| Ciphertext length | at most 16,640 bytes (2^14 + 256), at least 17 when encrypted |
| Plaintext length | at most 16,384 bytes |
| Records sent | at most 16,384 bytes of plaintext; no padding |
| Nonce | IV XOR 64-bit sequence number; separate read and write sequence numbers, reset at every key change; saturation at 2^64 - 1 fails with `PQPIPE_E_PROTO` (no wrap) |
| Inner content type | last non-zero byte of the plaintext; all-zero plaintext and protected ChangeCipherSpec refused |
| Plaintext records | only before the server's keys are in use, and ChangeCipherSpec |
| ChangeCipherSpec | only the single byte 0x01, unencrypted, at most 2 during the handshake |
| Handshake messages | up to 16,384 bytes each, may span records; must not interleave with application data |
| Empty application data records | accepted up to 32 consecutive non-data records |

## Alerts

- Received: warning-level `close_notify` (level 1, description 0) ends
  the read side (`pqpipe_read` returns 0) and wipes read keys. Invalid
  alert levels (neither 1 nor 2) or lengths other than 2 bytes give
  `PQPIPE_E_PROTO`. Every other alert ends the connection with
  `PQPIPE_E_ALERT - description`.
- Sent on failure (best effort, never after pqpipe's close_notify, never
  for I/O errors or received alerts):

| Error | Alert |
|---|---|
| `PQPIPE_E_MAC` | 20 bad_record_mac |
| `PQPIPE_E_PROTO` | 10 unexpected_message |
| `PQPIPE_E_SIG`, `PQPIPE_E_FINISHED` | 51 decrypt_error |
| `PQPIPE_E_X509_UNTRUSTED` | 48 unknown_ca |
| `PQPIPE_E_X509_EXPIRED` | 45 certificate_expired |
| `PQPIPE_E_X509_NAME`, `PQPIPE_E_X509_BAD` | 42 bad_certificate |
| anything else | 40 handshake_failure |

- close_notify is sent as a warning-level alert.

## After the handshake

| Message | Handling |
|---|---|
| NewSessionTicket (4) | parsed for length, ignored (counts toward 32 consecutive non-data limit) |
| KeyUpdate (24) | body must be one byte, 0 or 1, and end its record (counts toward 32 consecutive non-data limit). The read key is updated. If 1 (update_requested) and pqpipe has not sent close_notify: buffered data is flushed, a KeyUpdate(0) is sent under the old key, then the write key is updated. |
| anything else | `PQPIPE_E_PROTO` |
| ChangeCipherSpec | `PQPIPE_E_PROTO` |

## Not supported

Session resumption, PSK, 0-RTT, client certificates, ALPN, OCSP
stapling and other revocation checks, Certificate Transparency, Ed25519
or P-521 certificates/groups, TLS 1.2 and earlier, record size limit,
post-handshake authentication, certificate compression, IP address SANs.
