# Changelog

All notable changes to pqpipe. Versions follow [Semantic Versioning](https://semver.org/).

## 0.1.0-dev (unreleased)

First import, from the TLS 1.3 spike in CodeOSX.

- TLS 1.3 client: TLS_CHACHA20_POLY1305_SHA256, X25519MLKEM768 key share,
  secp384r1 via HelloRetryRequest only; ECDSA P-256/P-384 server
  signatures; X.509 chain validation with ECDSA and RSA PKCS#1 chains.
- `pqpipe` command: relays stdin/stdout over TLS, half-close on end of
  input, `-v`, `-c CAFILE` / `PQPIPE_CA_FILE` (added to the embedded
  roots), `-n NAME`, exit status 0/1/2.
- `make install` / `make uninstall` (PREFIX, default /usr/local; DESTDIR).
- `libpqpipe.a` with the public header `pqpipe.h`: trust store, handshake,
  buffered write, read (including non-blocking reads after the
  handshake), close_notify, peer info, error names.
- Four embedded P-384 roots: GTS Root R3, GTS Root R4, ISRG Root X2,
  SSL.com TLS ECC Root CA 2022 (`scripts/gen_anchors.py`).
- Vendored BearSSL 0.6 (38 sources) and mlkem-native v2.1.0, unmodified.
- Tests: ML-KEM known answers (ours and upstream's gen_KAT hash), unit
  tests, local OpenSSL server matrix, record-level MITM cases, the
  31-case X.509 matrix, online tests; three fuzz targets.
