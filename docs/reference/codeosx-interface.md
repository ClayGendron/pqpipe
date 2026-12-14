# CodeOSX interface

CodeOSX, a C89 Claude CLI for old Macs, runs `pqpipe` as a child process
when the system's TLS cannot reach api.anthropic.com, or always when
`CODEOSX_TLS=pqpipe`. This page lists exactly what CodeOSX relies on
(from CodeOSX's `src/net.c`). **Everything here is a stable interface:**
a pqpipe release must not change it without a major version bump and a
matching CodeOSX change. `make test` covers points 1 to 9.

## How CodeOSX finds pqpipe

In this order, the first executable regular file wins:

1. `CODEOSX_PQPIPE` (must be an absolute path; if set and not usable,
   CodeOSX reports an error and does not search further);
2. `pqpipe` in each absolute directory of `PATH`;
3. `/usr/local/bin/pqpipe`;
4. `/opt/homebrew/bin/pqpipe`.

So `make install` (default `PREFIX=/usr/local`) is enough.

## Invocation

```
pqpipe -v HOST:PORT
```

- Exactly these arguments, passed with `execv` (no shell). `HOST` never
  starts with `-`. No `-c`, `-n` or environment variables are added, but
  pqpipe inherits CodeOSX's environment, so a user's `PQPIPE_CA_FILE`
  applies.
- stdin and stdout are the same `AF_UNIX` stream socket (one end of a
  `socketpair`); stderr is a pipe. File descriptors 3 to 255 are closed.
- pqpipe runs in its own process group.

## What pqpipe must do

| # | Behaviour | Where in pqpipe |
|---|---|---|
| 1 | Accept `-v HOST:PORT` and connect to `HOST:PORT`, using `HOST` as the server name. | `main` |
| 2 | Print, after a successful handshake and before writing any application data to stdout, a stderr line starting with `pqpipe: TLS 1.` and ending in `\n`, of the form `pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group GROUP (0xCODE)`. CodeOSX waits for it as "handshake done". | `main`, `-v` |
| 3 | In that line, the word after `group ` (up to a space or newline) is the group name: `X25519MLKEM768` or `secp384r1`. The 7 characters starting at `TLS 1.` (`TLS 1.3`) are shown too. CodeOSX shows both in `/status`. | `main` |
| 4 | Print no other line starting with `pqpipe: TLS 1.`. CodeOSX checks only the start of each line, but pqpipe goes further: no other line contains ` TLS 1.` at all (not the `connected to` line, the usage text or any error message), so an older CodeOSX that searched anywhere in the line is safe too. (Before 2026-12-13 the "no common parameters" error did contain it.) | `main`, `pqpipe_strerror` |
| 5 | On failure, print one error line on stderr and exit non-zero. CodeOSX shows the last non-empty stderr line. | `die`, `tls_die` |
| 6 | Exit status 2 or more for usage and configuration errors; 1 for connection and TLS failures. CodeOSX does not retry when the status is 2 or more. | `main` |
| 7 | Certificate failures contain the word `certificate`; alerts from the server contain the word `alert`. CodeOSX does not retry those either. | `pqpipe_strerror`, `tls_die` |
| 8 | Relay stdin to the server and the server to stdout, as plaintext, until the end. | `relay` |
| 9 | Exit 0 only when the session ended cleanly (server close_notify, or TCP close after pqpipe's close_notify). CodeOSX treats end of stdout with any other exit status as an error. | `relay` |
| 10 | Exit promptly on `SIGTERM` (CodeOSX sends it when it drops a connection, then waits for the process). | default signal action |

## Tests

| Point | Test |
|---|---|
| 1, 2, 3, 8, 9 | `tests/run.sh`: `examples/spawn.c` runs pqpipe this way (`-v`, waits for ` TLS 1.3, `, then relays) against a local server, with three pipes where CodeOSX uses one socketpair for stdin and stdout (pqpipe only reads fd 0 and writes fd 1, so both work); `group_case` checks the group text; `tests/net.sh` runs it against example.com. |
| 5, 6, 7 | `tests/run.sh`: `expect_exit` cases and the refusal cases check status and message. |
| 4 | `tests/unit.c` checks every `pqpipe_strerror` text; `tests/run.sh` checks the usage text. |
| 10 | Not tested; pqpipe installs no `SIGTERM` handler. |

## Changing the interface

If a change touches any point above, change CodeOSX's `src/net.c` in the
same release, note it in `CHANGELOG.md` as breaking, and bump the major
version (or, before 1.0, the minor version). Adding new stderr lines
after the TLS line, or new options, is compatible.
