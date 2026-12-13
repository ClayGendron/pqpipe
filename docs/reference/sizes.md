# Sizes and memory

All numbers measured on 2026-12-13 on macOS 26.5, Apple silicon, from
commit-time sources, unless noted.

## Binary

`make size` fails above 131,072 bytes (128 KiB).

| Build | Command | `pqpipe` bytes |
|---|---|---|
| arm64, Apple clang 17, `-Oz` + LTO | `make` | 79,064 |
| arm64, Apple clang 17, no LTO | `make LTO=0` | 95,592 |
| arm64, Homebrew GCC 16.1 | `make CC=gcc-16` | 95,016 |
| arm64, Homebrew GCC 15.3 | `make CC=gcc-15` | 95,144 |
| x86_64, Apple clang 17, deployment target 10.13 (not run) | `make ARCHFLAGS="-arch x86_64 -mmacosx-version-min=10.13"` | 66,560 |
| arm64, Apple clang 21 (GitHub CI, commit b22af16) | `make` | 79,224 |

| Library | Bytes |
|---|---|
| `libpqpipe.a`, arm64, Apple clang 17 | 94,952 |
| `libpqpipe.a`, x86_64, Apple clang 17 | 88,712 |

A program that links `libpqpipe.a` gets only the members it uses, after
dead-stripping.

## Memory

| Item | Size | How measured |
|---|---|---|
| `pqpipe_conn` (one connection) | 49,808 bytes | `sizeof`, arm64 |
| `pqpipe_info` | 88 bytes | `sizeof`, arm64 |
| Stack for a handshake | 23,592 bytes peak | thread with a painted 512 KB stack running a full handshake and GET against api.anthropic.com, example.com and valid.x2.test-certs.letsencrypt.org; identical for all three; `libpqpipe.a`, arm64 |
| Command, maximum resident set size | 1,654,784 bytes | `/usr/bin/time -l pqpipe -v example.com` with one HTTP request; most of it is the system's own libraries |
| Command, peak memory footprint | 1,147,168 bytes | same run |

The command keeps its `pqpipe_conn` and a 16 KB relay buffer in static
storage, not on the stack. The trust store is on the heap: a few hundred
bytes for the embedded anchors, plus copies of whatever `-c` adds.
