# Changelog

All notable changes to pqpipe. Versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a change to the
[CodeOSX interface](docs/reference/codeosx-interface.md) or the library
API bumps the minor version.

## 0.1.0-dev (unreleased)

First version, split out of CodeOSX, where it began as a replacement
for a BearSSL TLS 1.2 engine.

### Features

- TLS 1.3 client: TLS_CHACHA20_POLY1305_SHA256 only; X25519MLKEM768 key
  share, secp384r1 only after a HelloRetryRequest; ECDSA P-256/P-384
  server signatures; X.509 chain validation with ECDSA and RSA PKCS#1
  v1.5 signatures in the chain.
- `pqpipe` command: relays stdin and stdout over TLS, half-close at end
  of input; options `-v`, `-c CAFILE` (added to the embedded roots;
  default `PQPIPE_CA_FILE`), `-n NAME`, `-V`, `-h`; exit status 0, 1
  or 2.
- `libpqpipe.a` and `pqpipe.h`: trust store, handshake, buffered write,
  read (also non-blocking after the handshake), close_notify,
  connection info, error names.
- Four embedded P-384 roots: GTS Root R3, GTS Root R4, ISRG Root X2,
  SSL.com TLS ECC Root CA 2022.
- Vendored, unmodified: BearSSL 0.6 (38 sources) and mlkem-native
  v2.1.0.
- `make install` and `make uninstall` (`PREFIX`, `DESTDIR`); the three
  license files go to `share/doc/pqpipe/`. `make help`.
- Examples: `examples/fetch.c` (library) and `examples/spawn.c`
  (running the command), both built and run by the tests.
- Documentation in `docs/`, checked against the code by `make test`.

### Fixed before the first release

- The PQPIPE_E_ALGO message and the usage text contained " TLS 1.",
  which CodeOSX takes as "handshake done" on pqpipe's stderr; a server
  with no common parameters looked like a successful handshake. The
  texts changed: `no common parameters (protocol version, cipher suite
  or key exchange group)`.
- `pqpipe_read` before a handshake returned 0 (as if the server had
  closed); it now returns `PQPIPE_E_IO`.
- The fuzz step in CI hung: the ASan runtimes of GCC 15 and Apple clang
  17 deadlock at startup on macOS 26. `fuzz/cc.sh` now picks a compiler
  whose runtime works, and `fuzz/run.sh` runs each target under a
  watchdog that reports a hang with stack samples.
- Linker flags that shrink the binary are now probed, so old linkers
  that lack them still work.

### Tests

ML-KEM known answers (pqpipe's build and upstream's `gen_KAT`), unit
tests, a local OpenSSL server matrix, 17 record-level
man-in-the-middle runs, the 31-case X.509 matrix, documentation
checks, online tests, and three fuzz targets.
