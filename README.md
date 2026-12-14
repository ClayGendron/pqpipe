# pqpipe

A small, general-purpose TLS 1.3 client with post-quantum key exchange
(X25519MLKEM768), written in C89 for Mac OS X 10.0 through current
macOS and other POSIX systems. No dependencies; the command stays under
128 KiB.

> **Status: experimental.** About 2,000 lines of protocol and
> certificate code (`src/tls.c`, `src/x509.c`) carry the security of
> every connection. See [SECURITY.md](SECURITY.md).

pqpipe comes in two forms:

- **A command.** `pqpipe host[:port]` connects, runs the handshake, and
  relays standard input to the server and the server to standard
  output, like a TLS netcat. Any program that can start a process gets
  post-quantum TLS this way. CodeOSX, a Claude client for old Macs, uses
  it so.
- **A C library.** `libpqpipe.a` with one header, `pqpipe.h`.

It speaks TLS 1.3 with ChaCha20-Poly1305 (preferred), AES-256-GCM-SHA384
and AES-128-GCM-SHA256, ECDSA and RSA-PSS server authentication, and
22 embedded public roots (plus `-S` for the system CA bundle and `-c`
for extra PEM files). It sends an `X25519MLKEM768` key share first and
falls back via HelloRetryRequest to `secp384r1`, `x25519`, or
`secp256r1` for servers without post-quantum support; pass `-P` to
restrict key exchange to `X25519MLKEM768` and `secp384r1` only.
Cryptography comes from [BearSSL](https://bearssl.org/) and
[mlkem-native](https://github.com/pq-code-package/mlkem-native), both
vendored unmodified.

## Quick start

```
$ git clone https://github.com/ClayGendron/pqpipe
$ cd pqpipe
$ make && sudo make install
$ printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | pqpipe -v example.com
pqpipe: connected to example.com:443 (104.20.23.154), name example.com
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 4 certificates sent, 3 verified up to anchor "SSL.com TLS ECC Root CA 2022"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
HTTP/1.1 200 OK
...
pqpipe: closed by the server (TCP close after our close_notify)
```

Pass `-P` when you want to refuse servers that do not support
`X25519MLKEM768` or `secp384r1`:

```
$ pqpipe -P github.com </dev/null
pqpipe: github.com:443: server sent fatal alert 40 (handshake_failure)
```

## Documentation

Start with the [documentation index](docs/README.md). The main pages:

- Tutorials: [your first connection](docs/tutorials/first-connection.md),
  [use pqpipe from your program](docs/tutorials/from-your-program.md)
- How-to: [install](docs/how-to/install.md),
  [trust a private CA](docs/how-to/trust-a-private-ca.md),
  [troubleshoot](docs/how-to/troubleshoot.md),
  [use with CodeOSX](docs/how-to/use-with-codeosx.md)
- Reference: [command line](docs/reference/cli.md),
  [library](docs/reference/library.md),
  [protocol](docs/reference/protocol.md),
  [platforms](docs/reference/platforms.md)
- Explanation: [threat model](docs/explanation/threat-model.md),
  [design](docs/explanation/design.md),
  [the December 2026 changes](docs/explanation/december-2026.md)

## Platforms

Verified on macOS 26 (Apple silicon) with Apple clang and GCC 16.
Written for, but **not yet tested on**, Mac OS X 10.0 to 10.12,
PowerPC, old GCC versions, Linux and the BSDs. See
[platforms](docs/reference/platforms.md).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems
privately, as described in [SECURITY.md](SECURITY.md).

## License

pqpipe is under the MIT license ([LICENSE](LICENSE)), Copyright (c)
2026 Clay Gendron. It includes:

- BearSSL 0.6 by Thomas Pornin, MIT license
  ([vendor/bearssl/LICENSE.txt](vendor/bearssl/LICENSE.txt));
- mlkem-native v2.1.0 by the PQ Code Package project, Apache-2.0 or ISC
  or MIT, used under MIT
  ([vendor/mlkem-native/LICENSE](vendor/mlkem-native/LICENSE)).

`make install` installs all three license files to
`share/doc/pqpipe/`. Include them when you redistribute a binary.
