# Supported platforms

pqpipe is written for Mac OS X 10.0 through current macOS and for other
POSIX systems. Most of that range has **not** been tried. This table
says what has been.

## Status

| Platform | Compiler | Status |
|---|---|---|
| macOS 26.5, arm64 | Apple clang 17 | **Verified** 2026-12-13: builds, `make test` (62 passed), `make test-net` (9 passed), `make warn` |
| macOS 26.5, arm64, `IPV6=1` | Apple clang 17 | **Verified** by hand: connects to `[::1]` (no `make test` coverage) |
| macOS 26.5, arm64 | Homebrew GCC 16.1 | **Verified** 2026-12-13: `make test CC=gcc-16` (60 passed); fuzz targets build and run (ASan + UBSan) |
| macOS 26.5, arm64 | Homebrew GCC 15.3, Apple clang 17 | Release build fine; **their ASan runtimes hang at startup**, so they cannot build the fuzz targets |
| macOS 26.7 (GitHub `macos-26-arm64` runner) | Apple clang 21 | **Verified in CI** (run of commit b22af16): build, `make warn`, `make test` (55 passed then), `make size` (79,224 bytes) |
| macOS, x86_64, deployment target 10.13 | Apple clang 17 (cross) | **Builds only**: compiled and linked, never run |
| Mac OS X 10.0 to 10.12, PowerPC and i386 | GCC 2.95, 3.x, 4.0 (Apple) | **Intended, untested**. Nothing has been compiled for these yet. |
| Linux, the BSDs | GCC, clang | **Expected, untested**. The code uses only POSIX calls; the Makefile has a non-Darwin branch. |

## What the code assumes

- C89 with GNU extensions (`-std=gnu89`): `inline` in BearSSL's headers;
  no declarations after statements; no `long long` outside
  mlkem-native's Keccak (built with `-Wno-long-long`).
- System calls Mac OS X 10.0 had: `gethostbyname`, `socket`,
  `connect`, `select`, `fcntl`, `read`, `write`, `open("/dev/urandom")`,
  `snprintf`. `getaddrinfo` only with `IPV6=1`.
- `time_t` for certificate dates: with a 32-bit `time_t` (PowerPC Mac OS
  X), certificate checks fail after January 2038.
- Big- or little-endian: BearSSL and mlkem-native are endian-neutral C.

## Known risks on old systems

These are guesses until someone tries:

- The Makefile was written for GNU make 3.81; the oldest Developer
  Tools may ship an older make.
- Very old compilers may reject some of mlkem-native's C.
- `fuzz/` and `tests/` need tools a 2001 system does not have (python3,
  OpenSSL 3.5). Only `make` and `make install` are meant to work there.

Reports of a build on any untested platform are welcome: open an issue
with the output of `make` and `make size`, and of `pqpipe -v` against a
server.
