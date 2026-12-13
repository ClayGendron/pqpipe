# Review pqpipe's security

*For reviewers.* pqpipe has not been reviewed by anyone but its author.
This guide shows where the security-critical code is, what to confirm
in each part, and which weaknesses are already known. Report what you
find as described in [SECURITY.md](../../SECURITY.md).

## Where the risk is

| File | Lines | Role |
|---|---|---|
| `src/tls.c` | 1,163 | record layer, handshake, key schedule, post-handshake messages |
| `src/x509.c` | 690 | DER parsing, certificate path validation, host name matching |
| `src/anchors.c` | 300 | trust store, PEM reader |
| `src/main.c` | 457 | command line, relay |
| `src/mlkem768.c` | 10 | configuration of mlkem-native |

`src/tls.c` and `src/x509.c`, about 1,850 lines together, carry the
security of every connection. All cryptographic arithmetic is in
BearSSL 0.6 and mlkem-native v2.1.0, both vendored unmodified; their
upstream projects review them.

What each part should do is specified in the reference:
[protocol profile](../reference/protocol.md) and
[certificate rules](../reference/certificates.md).

## Checklist

What a reviewer should confirm, file by file. Items marked **gap** are
deliberate omissions or weaknesses already known.

## Record layer (`src/tls.c`: `rec_next`, `seal`)

- [ ] Record header: version major byte 3, ciphertext length at most
      2^14 + 256, plaintext at most 2^14; `in[]` accounting (`in_len`,
      `rec_len`, `memmove`) never reads or writes past the buffer.
- [ ] AEAD: ChaCha20-Poly1305 nonce = IV XOR 64-bit sequence number;
      separate read/write sequence numbers, reset on every key change;
      tag compared in constant time before any plaintext is used.
- [ ] TLSInnerPlaintext: zero padding stripped, empty content rejected,
      inner content type taken from the last non-zero byte.
- [ ] Unencrypted ChangeCipherSpec accepted only as the single byte 0x01
      during the handshake (middlebox compatibility), refused afterwards.
- [ ] Alerts: every alert except close_notify ends the connection
      (user_canceled included); our own fatal alert is best-effort and is
      never sent after our close_notify.
- [ ] `app` pointer into `in[]` is only used while `app_len > 0`, before
      the next `rec_next` moves the buffer.
- [ ] Non-blocking reads (`PQPIPE_WOULDBLOCK` -> `PQPIPE_E_WANT`) keep the
      partial record and are only possible after the handshake.

## Handshake (`src/tls.c`: `pqpipe_handshake`)

- [ ] ClientHello: one key share (X25519MLKEM768 = ML-KEM-768 ek || X25519
      public), supported_groups lists only 0x11EC and 0x0018, one cipher
      suite, TLS 1.3 only, 32-byte compatibility session id, SNI <= 253
      bytes.
- [ ] ServerHello: session id echoed, cipher 0x1303, null compression,
      supported_versions = 0x0304, key_share group and length exactly as
      expected; any extension we did not offer is refused. **Gap:**
      duplicate extensions are not rejected (the transcript authenticates
      them; confirm that is enough).
- [ ] HelloRetryRequest: at most one, only to secp384r1, cookie 3..4096
      bytes echoed, message_hash transcript construction, CH2 identical to
      CH1 except key share and cookie, second ServerHello must match.
      A HelloRetryRequest without key_share (cookie only) is refused
      (`PQPIPE_E_ALGO`): RFC 8446 allows it, pqpipe does not support it.
- [ ] Shared secret: ML-KEM-768 decapsulation (implicit rejection) ||
      X25519, in that order; X25519 all-zero output refused; the P-384 peer
      point validated by BearSSL's `mul`; P-384 scalar below the order.
- [ ] Key schedule: HKDF-Expand-Label (`expand`: label + context fit the
      fixed `info` buffer), the precomputed `DERIVED0`, handshake and
      application traffic secrets, Finished keys.
- [ ] Handshake reassembly in `hs[]` (16 KB): messages spanning records,
      key changes only at record boundaries (`hs_len == 0` checks).
- [ ] EncryptedExtensions: only server_name and supported_groups allowed.
      CertificateRequest refused.
- [ ] Certificate: empty request context; at most 8 certificates passed to
      the verifier; per-certificate extensions skipped.
- [ ] CertificateVerify: scheme tied to the leaf curve (0x0403 with P-256,
      0x0503 with P-384), signed content per RFC 8446 4.4.3, the leaf key
      copied out of `hs[]` before it is reused.
- [ ] Finished: verified in constant time before any application data is
      read; client Finished sent after the dummy ChangeCipherSpec.
- [ ] Secrets wiped after use: ML-KEM decapsulation key, key shares,
      random coins, shared secret, handshake and master secrets. **Gap:**
      not the BearSSL hash/HMAC contexts or other stack temporaries.
- [ ] Randomness only from `/dev/urandom`; failure aborts the handshake.

## Post-handshake (`src/tls.c`: `post_hs`, `pqpipe_read`, `pqpipe_close_notify`)

- [ ] NewSessionTicket parsed for length and ignored.
- [ ] KeyUpdate: exactly one byte (0 or 1) at a record end; read key
      updated; on update_requested any buffered data is flushed, our
      KeyUpdate is sent under the old key, then the write key changes; no
      reply once our close_notify has been sent.
- [ ] close_notify: reads return 0 after the server's; writes refused after
      ours.

## X.509 (`src/x509.c`)

- [ ] DER reader `pqp_x509_der`: tag match, at most 3 length bytes, minimal
      length encoding, every length checked against the enclosing end.
- [ ] Certificate parsing: TBS signature algorithm equal to the outer one,
      v1/v2/v3 handling, issuer/subject unique IDs skipped, extensions only
      in v3, unknown critical extensions refused, duplicate known
      extensions refused.
- [ ] Time: UTCTime and GeneralizedTime in Z form only, calendar
      validation, comparison in days and seconds. **Gap:** 32-bit `time_t`
      systems fail after 2038.
- [ ] Host names: dNSName SAN only, ASCII case-insensitive, one leading
      `*.` label and never `*.tld`. **Gap:** no iPAddress SANs, no
      common-name fallback, IDNA not interpreted.
- [ ] Path: chain used as sent (no reordering or AIA fetching); issuer DN
      equals parent subject byte for byte; parent is v3 with cA, keyCertSign
      if keyUsage present, pathLenConstraint, validity; first matching
      anchor wins.
- [ ] Leaf: digitalSignature if keyUsage present, serverAuth or
      anyExtendedKeyUsage if EKU present, validity, name.
- [ ] Signatures: ECDSA P-256/P-384 with SHA-256/384 and RSA PKCS#1 v1.5
      with SHA-256/384, all verified by BearSSL i31 code.
- [ ] **Gap:** no revocation (OCSP, CRL), no Certificate Transparency.
- [ ] **Gap:** nameConstraints marked critical are refused (so constrained
      CAs fail closed), but a non-critical nameConstraints extension is
      ignored, which would not restrict that CA.
- [ ] **Gap:** policy constraints ignored; no minimum RSA key size (BearSSL
      verifies up to 4096 bits); trust anchors' own validity and
      constraints are not checked.
- [ ] **Gap:** P-256 CA keys are accepted anywhere in the chain. Chrome
      plans to distrust them in Web PKI chains from 15 March 2027;
      api.anthropic.com's intermediate (WE1) has one today. See
      [the December 2026 changes](../explanation/december-2026.md).
- [ ] Direct trust: a non-CA certificate in a CA file is trusted when the
      leaf's subject DN and public key match it; the leaf's signature is
      then not checked (same model as BearSSL).

## Trust store (`src/anchors.c`)

- [ ] PEM reader: line-based base64 decoding, objects other than
      certificates skipped, malformed base64 skips the object.
- [ ] `-c` and `PQPIPE_CA_FILE` **add** to the embedded roots; every CA
      certificate in the file becomes an anchor.
- [ ] Embedded anchors (`src/anchors_data.h`) regenerate identically from
      `anchors/*.pem` (`make test` checks this).

## Command (`src/main.c`)

- [ ] Arguments: host length, port range, IP literals need `-n`.
- [ ] Only the `-v` handshake line contains ` TLS 1.` on stderr (CodeOSX
      treats it as "handshake done"); `tests/unit.c` checks the error
      texts.
- [ ] Relay: socket non-blocking only after the handshake; writes block
      (a server that refuses to read while sending can stall a large
      upload); stdout EPIPE ends the session.
- [ ] A TCP close without close_notify is an error unless our
      close_notify was already sent.

## Build

- [ ] `PQPIPE_FUZZ` (null cipher, fixed randomness, verification failures
      ignored) and `PQPIPE_TEST_HOOK` (fault injection) are never defined
      by the release targets of the Makefile.
- [ ] Vendored code is unmodified (`vendor/*/VENDORED.txt` has a
      command that compares each file with the release tarball).

## What testing covers

`make test` runs ML-KEM known-answer tests, unit tests, a local OpenSSL
server matrix including refusal of non-post-quantum and TLS 1.2
servers, KeyUpdate, 17 record-level man-in-the-middle runs and a
31-case X.509 matrix. Three fuzz targets run under ASan and UBSan in CI
and have had no findings so far. See [tests](../reference/tests.md).
None of this replaces a review.
