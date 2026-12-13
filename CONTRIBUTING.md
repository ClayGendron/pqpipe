# Contributing to pqpipe

Thank you for helping. Bug reports, test results from untested
platforms and reviews are as welcome as code. Security problems go
through [SECURITY.md](SECURITY.md), not public issues.

## Before you start

Open an issue first for anything larger than a small fix. pqpipe stays
small on purpose ([why](docs/explanation/design.md)): a new feature has
to be worth its bytes, and the binary must stay under 128 KiB.

## Build and test

```
$ make            # pqpipe and libpqpipe.a
$ make test       # offline tests; about 30 seconds
$ make test-net   # against real servers
$ make size       # fails above 131072 bytes
```

`make test` needs python3 and OpenSSL 3.5 or later for its server tests;
without them it skips those parts and says so. See
[tests](docs/reference/tests.md) and [build](docs/reference/build.md).

If you change `src/tls.c` or `src/x509.c`, also run the fuzzers (on
macOS 26 this needs Homebrew GCC 16 or later):

```
$ make fuzz-run FUZZ_TIME=60
```

## C rules

The code must build with old compilers (GCC 2.95 and up) in C89 mode
with GNU extensions:

- `-std=gnu89 -pedantic -Wall -Wextra -Werror` must stay clean: `make
  warn` checks it, and so does CI.
- Declare variables at the start of a block, never after a statement.
  No `for (int i = 0; ...)`.
- No `long long`, no `//` comments, no C99 headers (`stdint.h`,
  `stdbool.h`), no designated initializers, no variable-length arrays.
- Only POSIX calls that Mac OS X 10.0 had (see
  [platforms](docs/reference/platforms.md)). `getaddrinfo` only behind
  `PQPIPE_HAVE_GETADDRINFO`.
- No dynamic memory on the connection path; `pqpipe_conn` is fixed
  size.
- Keep the style of the surrounding code: 4-space indents, braces on
  every `if`, a comment above each function that is not obvious.

The vendored code in `vendor/` is never edited. If you need another
BearSSL primitive, see [Add or update BearSSL code](docs/how-to/maintain-bearssl.md).

## Tests and docs with every change

- A bug fix comes with a test that fails without it.
- A change to behaviour updates the reference page that describes it
  (`docs/reference/`). `make test` checks the usage text, the API, the
  make targets, the error messages and the links (`tests/docs.sh`).
- A change visible to users gets a line in `CHANGELOG.md`.
- Anything listed in the [CodeOSX interface](docs/reference/codeosx-interface.md)
  is a stable contract. Do not change it without a matching CodeOSX
  change.

## Commits and pull requests

- One logical change per commit. The tests pass at every commit.
- Subject line: imperative, under about 60 characters, no full stop
  ("Refuse a second HelloRetryRequest").
- Body: what changed and why, wrapped at 72 columns. For a bug, what
  went wrong.
- Pull requests run CI on macOS (build, `make warn`, `make test`,
  `make size`, install, fuzzing). Keep it green.

By contributing you agree that your work is licensed under the MIT
license of the project ([LICENSE](LICENSE)).
