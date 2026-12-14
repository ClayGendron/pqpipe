# Command line reference

The `pqpipe` command connects to a TLS 1.3 server, runs the handshake,
then relays its standard input to the server and the server's data to
its standard output. Source: `src/main.c`.

## Synopsis

```
pqpipe [-v] [-s] [-P] [-S] [-t SEC] [-c CAFILE] [-n NAME] host[:port]
pqpipe -V
pqpipe -h
```

The output of `pqpipe -h` (checked by `make test`):

<!-- usage -->
```
usage: pqpipe [-v] [-s] [-P] [-S] [-t SEC] [-c CAFILE] [-n NAME] host[:port]
  Post-quantum TLS (TLS 1.3, X25519MLKEM768) to host:port (default 443);
  relays stdin to the server and the server to stdout.
  -v         print the negotiated group, cipher and chain to stderr
  -s         require server close_notify even after stdin ends
  -P         strict groups: only X25519MLKEM768 and secp384r1
  -S         also trust the system CA bundle
  -t SEC     handshake and connect timeout in seconds (1 to 3600)
  -c CAFILE  also trust the certificates in this PEM file
             (default: $PQPIPE_CA_FILE, if set)
  -n NAME    server name for SNI and certificate check (default: host)
  -V         print the version
  -h         print this help
```
<!-- /usage -->

## Arguments

| Argument | Meaning |
|---|---|
| `host` | Host name to resolve and connect to. 1 to 255 printable non-whitespace ASCII bytes. Also the server name (SNI and certificate check) unless `-n` is given. |
| `host:port` | Port 1 to 65535, decimal digits only. Default 443. |
| `[addr]:port`, `[addr]` | IPv6 address literal in brackets. Needs a build with `IPV6=1` to connect; needs `-n`. |

A bare IPv6 address (more than one `:`) is taken as a host without a
port.

## Options

Options and the host may come in any order. A repeated option replaces
the earlier value. Options cannot be combined (`-vn` is a usage error).
There is no `--`.

| Option | Meaning |
|---|---|
| `-v` | After the handshake, print three lines about the connection to stderr, and one line when the connection ends. See [Verbose output](#verbose-output). |
| `-s` | Strict close: require the server's authenticated `close_notify` alert even after stdin ends and pqpipe has sent its own `close_notify`. A plain TCP close fails with exit status 1. |
| `-P` | Strict key exchange groups: only offer `X25519MLKEM768` and `secp384r1` (no `x25519` or `secp256r1` fallback). |
| `-S` | Also load the operating system's CA bundle (trying standard POSIX paths) and add its certificates to the trust store. |
| `-t SEC` | Overall timeout in seconds (1 to 3600) covering TCP connect and the TLS handshake, cleared once the handshake completes. |
| `-c CAFILE` | Read the PEM file `CAFILE` and **add** its certificates to the embedded trust anchors. A CA certificate (basicConstraints cA true) becomes a trust anchor. A non-CA certificate is trusted directly as a pinned leaf: the server's leaf DER SHA-256 digest must match it exactly, and it must still be in its validity period and match the name. Overrides `PQPIPE_CA_FILE`. See [certificate rules](certificates.md). |
| `-n NAME` | Server name sent in SNI and checked against the certificate. 1 to 253 printable non-whitespace ASCII bytes. Required when `host` is an IP address literal. |
| `-V` | Print `pqpipe 0.1.0-dev` (the `PQPIPE_VERSION` of `pqpipe.h`) to stdout and exit 0. |
| `-h`, `--help` | Print the usage text to stderr and exit 0. |

`-c`, `-n` and `-t` need a value; as the last argument they are a usage error.

## Environment

| Variable | Meaning |
|---|---|
| `PQPIPE_CA_FILE` | Default for `-c`. Ignored if empty. |

No other variable changes pqpipe's behaviour. The system resolver's own
configuration applies to name lookups.

## Host name resolution

The default build uses `gethostbyname` and connects over IPv4, trying
each address in turn. A build with `make IPV6=1` uses `getaddrinfo` and
tries every address family it returns. By default there is no connect
timeout and no read timeout unless `-t SEC` is passed: pqpipe waits as
long as the operating system does.

## Standard streams

| Stream | Contents |
|---|---|
| stdin | Bytes to send to the server. Read in chunks of up to 16,384 bytes; each chunk is sent at once (one or more TLS records). End of file sends close_notify (see [Closing](#closing)); a read error sends close_notify and exits 1. |
| stdout | Exactly the application data the server sent, nothing else. Written with blocking writes. |
| stderr | With `-v`, the verbose lines. On failure, one error line. Nothing else. |

stdin and stdout may be the same socket (for example one end of a
`socketpair`, as CodeOSX uses).

pqpipe ignores `SIGPIPE`. It does not catch `SIGTERM` or `SIGINT`: they
end it at once, without close_notify.

## Verbose output

With `-v`, after a successful handshake and before any application data
is written to stdout, pqpipe prints these three lines to stderr, in this
order:

```
pqpipe: connected to HOST:PORT (ADDRESS), name NAME
pqpipe: TLS 1.3, CIPHER, group GROUP (0xCODE)
pqpipe: chain: N certificates sent, M verified up to anchor "ANCHOR"; leaf KEYTYPE, signature SCHEME
```

| Field | Values |
|---|---|
| `HOST`, `PORT` | As given on the command line. |
| `ADDRESS` | Numeric address connected to. |
| `NAME` | The server name (`-n`, else `HOST`). |
| `CIPHER` | `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384` or `TLS_AES_128_GCM_SHA256`. |
| `GROUP (0xCODE)` | `X25519MLKEM768 (0x11ec)`, `secp384r1 (0x0018)`, `x25519 (0x001d)` or `secp256r1 (0x0017)`. Four lowercase hex digits. |
| `N` | Certificates the server sent. |
| `M` | Certificates used up to the anchor, leaf included (1 for a pinned leaf). |
| `ANCHOR` | Common name of the trust anchor, `?` for non-printable bytes, at most 63 bytes. Empty if the anchor has no common name. |
| `KEYTYPE` | `ECDSA P-256`, `ECDSA P-384`, or `RSA BITS` (`2048` to `4096`). |
| `SCHEME` | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `rsa_pss_rsae_sha256` or `rsa_pss_rsae_sha384`. |

The second line is a stable interface: programs may wait for a complete
line starting with `pqpipe: TLS 1.3, ` (or containing ` TLS 1.3, `) to
know that the handshake has finished, and read the group name after
`group `. See [CodeOSX interface](codeosx-interface.md).

When the connection ends cleanly, `-v` adds one of:

```
pqpipe: closed by the server (close_notify)
pqpipe: closed by the server (TCP close after our close_notify)
```

Real output:

```
$ printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | pqpipe -v example.com
pqpipe: connected to example.com:443 (172.66.147.243), name example.com
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 4 certificates sent, 3 verified up to anchor "SSL.com TLS ECC Root CA 2022"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
HTTP/1.1 200 OK
...
pqpipe: closed by the server (TCP close after our close_notify)
```

## Closing

- **End of stdin**: pqpipe flushes what it has, sends close_notify (a
  TLS 1.3 half-close) and keeps reading from the server. It sends nothing
  more.
- **Server's close_notify**: pqpipe sends its own close_notify (if it has
  not yet), and exits 0 at once. Input not yet read from stdin is not
  sent.
- **TCP close after our close_notify**: accepted as the end (exit 0)
  unless `-s` is given. Many servers (Cloudflare and Google among them)
  answer a client's close_notify this way. This end is not authenticated:
  use `-s` or your protocol's framing (HTTP `Content-Length` or chunked
  encoding) to detect truncation. See [Closing a connection](../explanation/closing.md).
- **TCP close before our close_notify** (stdin still open, or with `-s`):
  an error, `connection closed without close_notify`, exit 1.
- **stdout closed by its reader** (`EPIPE`, for example `| head`):
  pqpipe sends close_notify and exits 1 without a message.

## Exit status

| Status | When |
|---|---|
| 0 | `-V` or `-h`; or the connection ended cleanly: the server sent close_notify, or (without `-s`) closed TCP after pqpipe's close_notify. |
| 1 | Name resolution, connection, TLS, certificate, or relay failure, with one line on stderr; or stdout closed by its reader (no message). |
| 2 | Usage or configuration error: bad arguments, IP address without `-n`, bad server name, bad timeout, unreadable or useless CA file, unavailable system CA bundle (`-S`), out of memory at start. |

A signal (for example `SIGTERM`) ends pqpipe with the usual signal status.

## Error messages

Every error is one line on stderr. Non-printable bytes in echoed
arguments are replaced with `?`. Errors before the connection starts
have the form `pqpipe: MESSAGE`; later ones have the form
`pqpipe: HOST:PORT: MESSAGE`. `MESSAGE` is one of the following. Causes
and fixes: [Troubleshooting](../how-to/troubleshoot.md).

Usage and configuration (exit 2):

| Message |
|---|
| the usage text (no host, an unknown option, a second host, `-c`, `-n` or `-t` without a value) |
| `bad address: ARG` (an `[` without `]`, or text after `]` other than `:port`) |
| `bad host name` (empty, 256 bytes or more, or contains whitespace/control characters) |
| `bad port: PORT` |
| `bad timeout: SEC` (not 1 to 3600) |
| `host is an IP address; give the certificate's DNS name with -n: HOST` |
| `bad server name (1 to 253 characters)` |
| `out of memory` |
| `cannot load system CA bundle` |
| `cannot open CA file PATH` |
| `no usable certificates in CA file PATH` |

Connection and TLS (exit 1):

| Message |
|---|
| `cannot resolve host` (with `IPV6=1`: `cannot resolve host: REASON`) |
| `cannot connect: REASON` (or just `cannot connect`) |
| `cannot configure socket: REASON` |
| `I/O error` |
| `connection closed without close_notify` |
| `protocol error (malformed or unexpected message)` |
| `record authentication failed` |
| `no common parameters (protocol version, cipher suite or key exchange group)` |
| `server signature (CertificateVerify) invalid` |
| `server Finished verification failed` |
| `cannot read /dev/urandom` |
| `unsupported server certificate key type` |
| `certificate rejected (malformed, unsupported or constraint violated)` |
| `certificate expired or not yet valid (check the system clock)` |
| `certificate not trusted (no path to a trust anchor)` |
| `certificate does not match the host name` |
| `server sent fatal alert N (NAME)` |
| `read from stdin failed: REASON` |
| `write to stdout failed: REASON` |
| `select failed: REASON` |

Every message containing `certificate` is a certificate problem, and
every message containing `alert` is an alert from the server. These
substrings are stable.
