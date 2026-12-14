# Build system reference

One `Makefile`, for GNU make 3.81 or later (what macOS ships). `make
help` prints its summary. Nothing outside the repository is needed to
build; the tests need a few common tools (see [Test tools](#test-tools)).

## Targets

| Target | What it does |
|---|---|
| `all` (default) | Builds `pqpipe` (size-optimised, with LTO if the compiler supports it) and `libpqpipe.a` (same flags, no LTO). |
| `help` | Prints the target and variable summary from the top of the Makefile. |
| `test` | Builds everything, runs `warn`, builds the test programs and examples, then runs `tests/run.sh`. Offline. |
| `test-net` | Builds `pqpipe`, `tlsprobe` and the examples, then runs `tests/net.sh` against real servers. |
| `size` | Prints the size of `pqpipe` in bytes; fails if it is over 131,072. |
| `warn` | Checks pqpipe's own sources with `-std=gnu89 -pedantic -Wall -Wextra -Werror` (`src/mlkem768.c` also with `-Wno-long-long`). |
| `anchors` | Regenerates `src/anchors_data.h` from `anchors/*.pem` with `$(PYTHON) scripts/gen_anchors.py`. |
| `fuzz` | Builds the three fuzz targets in `build/fuzz/` with ASan, UBSan and coverage. |
| `fuzz-run` | Builds them, then runs `fuzz/run.sh $(FUZZ_TIME)`: a 1-second smoke run of each, then `FUZZ_TIME` seconds each. |
| `install` | Builds, then copies files under `$(DESTDIR)$(PREFIX)` (see [Installed files](#installed-files)). |
| `uninstall` | Removes the installed files. |
| `clean` | Removes `build/`, `pqpipe`, `libpqpipe.a` and `pqpipe.dSYM`. |

## Variables

Set them on the command line: `make CC=gcc-16 LTO=0`.

| Variable | Default | Meaning |
|---|---|---|
| `CC` | `cc` | C compiler. |
| `CFLAGS` | empty | Added to every compile of the release objects. Must not define `PQPIPE_FUZZ` or `PQPIPE_TEST_HOOK` (the Makefile refuses). |
| `LDFLAGS` | empty | Added to the link of `pqpipe`. |
| `ARCHFLAGS` | empty | Added to every compile and link, for target and deployment version, for example `-arch x86_64 -mmacosx-version-min=10.13`. Also used by the flag probes. |
| `AR`, `RANLIB` | `ar`, `ranlib` | Archive tools for `libpqpipe.a`. |
| `LTO` | `1` | `0` turns off link-time optimisation of `pqpipe`. |
| `IPV6` | `0` | `1` defines `PQPIPE_HAVE_GETADDRINFO`: the command resolves with `getaddrinfo` and can connect over IPv6. The default uses `gethostbyname` (IPv4), as Mac OS X 10.0 had. |
| `TINY` | `0` | `1` drops stack canaries, CET, unwind tables, RELRO/`_FORTIFY_SOURCE` and macOS `__DATA_CONST` for the smallest possible retro binary. Default `0` keeps hardening enabled. |
| `PREFIX` | `/usr/local` | Install prefix. |
| `DESTDIR` | empty | Staging root prepended to `PREFIX` for `install` and `uninstall`. |
| `PYTHON` | `python3` | For `make anchors`. |
| `FUZZ_CC` | probed | Compiler for the fuzz targets. If unset, `fuzz/cc.sh` picks the first compiler whose ASan + UBSan runtime starts (Homebrew GCC newest first, then `CC`). |
| `FUZZ_TIME` | `60` | Seconds per fuzz target in `fuzz-run`. |

Environment variables read by the test scripts:

| Variable | Used by | Meaning |
|---|---|---|
| `OPENSSL` | `tests/run.sh` | OpenSSL 3.5+ binary with ML-KEM. Default: the first of Homebrew's and the system's `openssl` that lists `mlkem768`. |
| `REQUIRE_ALL` | `tests/run.sh` | `1`: missing tools fail the run instead of skipping tests (CI sets it). |
| `HANG_MARGIN` | `fuzz/run.sh` | Seconds a fuzz run may overrun before it counts as hung (default 60). |
| `PROBE_TIME` | `fuzz/cc.sh` | Seconds a sanitizer test program may take to start (default 20). |
| `ASAN_OPTIONS`, `UBSAN_OPTIONS` | `fuzz/run.sh` | Default `detect_leaks=0:abort_on_error=0` and `print_stacktrace=1:abort_on_error=0` if unset. |

## Compiler flags

Release objects (`pqpipe`, `libpqpipe.a`):

- `-std=gnu89 $(ARCHFLAGS) $(CFLAGS)`, warnings `-Wall -Wextra -pedantic`
  for pqpipe's own files, `-w` for BearSSL.
- `-Oz` if accepted, else `-Os`; `-ffunction-sections -fdata-sections`.
- Default (`TINY=0`): `-fstack-protector-strong` (or `-fstack-protector`),
  and on non-macOS `-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2`. With
  `TINY=1`: `-fomit-frame-pointer -fno-asynchronous-unwind-tables
  -fno-unwind-tables -fno-stack-protector -fcf-protection=none`.
- `pqpipe` only: `-flto` if accepted.
- Link, macOS: `-dead_strip -exported_symbol _main -no_function_starts`
  (plus `-no_data_const` only with `TINY=1`), each only if the linker
  accepts it; with LTO also `-mllvm -enable-machine-outliner=always` and
  `-mllvm -tail-merge-size=1`, each only if the linker's LTO plugin
  accepts it (older Xcode versions lack the outliner). Other systems:
  `--gc-sections` and `-s`, plus `-z relro -z now -z noexecstack` when
  `TINY=0`, each if accepted.
- Include paths: `-Isrc -isystem vendor/bearssl/inc -Ivendor/mlkem-native
  -Ivendor/mlkem-native/mlkem` (`-isystem` hides BearSSL's `static
  inline` from `-pedantic`).

Every optional flag is probed with the compiler (and `ARCHFLAGS`) first,
so old compilers get the subset they know.

Test programs: `-std=gnu89 -O1 -g -w`. `tlsprobe` adds
`-DPQPIPE_TEST_HOOK`. Fuzz targets: `-fsanitize=address,undefined
-fno-sanitize-recover=undefined -g -O1`, plus
`-fsanitize-coverage=trace-pc` on the code under test; `fuzz_pq` adds
`-DPQPIPE_FUZZ`.

## Build outputs

| Path | Contents |
|---|---|
| `pqpipe` | the command |
| `libpqpipe.a` | the library: `src/tls.c`, `x509.c`, `anchors.c`, `mlkem768.c` and the 43 BearSSL sources |
| `build/bin/`, `build/lib/` | objects for the two |
| `build/test/` | `kat`, `gen_kat`, `unit`, `libcheck`, `tlsprobe`, `fetch`, `spawn` |
| `build/fuzz/` | `fuzz_pq`, `fuzz_pq_real`, `fuzz_x509b`, `cc` (the compiler used), logs, `artifacts/` |

## Installed files

| File | Mode |
|---|---|
| `$(PREFIX)/bin/pqpipe` | 755 |
| `$(PREFIX)/lib/libpqpipe.a` | 644 |
| `$(PREFIX)/include/pqpipe.h` | 644 |
| `$(PREFIX)/share/doc/pqpipe/LICENSE` | 644 |
| `$(PREFIX)/share/doc/pqpipe/LICENSE.BearSSL` | 644 |
| `$(PREFIX)/share/doc/pqpipe/LICENSE.mlkem-native` | 644 |

`install` uses `mkdir -p`, `cp` and `chmod`, not `install(1)`, so it
behaves the same on Mac OS X 10.0. `uninstall` removes these six files
and the empty `share/doc/pqpipe` directory, nothing else.

## Test tools

| Tool | Needed by |
|---|---|
| a C compiler, GNU make, `sh` | everything |
| `python3` | `make anchors`; in `make test`: anchor regeneration, the local servers, the MITM proxy |
| OpenSSL 3.5+ with ML-KEM | `make test`: the local server tests (3.4+ makes the test PKI) |
| `shasum` or `sha256sum` | `make test` (ML-KEM KAT hash) |
| Internet access | `make test-net` |
| a compiler with a working ASan + UBSan runtime | `make fuzz` (on macOS 26: Homebrew GCC 16; GCC 15 and Apple clang 17 hang) |

Without python3 or a suitable OpenSSL, `make test` skips those parts and
says so; with `REQUIRE_ALL=1` it fails instead.
