# Use pqpipe with CodeOSX

CodeOSX is a Claude command line client in C89 for Mac OS X 10.0 and
later. It has no TLS code of its own: it uses the Mac's TLS or pqpipe.
pqpipe gives it TLS 1.3 with post-quantum key exchange on any Mac,
including those whose own TLS is too old to reach api.anthropic.com.

## 1. Install pqpipe where CodeOSX looks

```
$ git clone https://github.com/ClayGendron/pqpipe
$ cd pqpipe
$ make && sudo make install
```

CodeOSX looks for `pqpipe` in `CODEOSX_PQPIPE` (a full path), then in
each absolute directory of `PATH`, then in `/usr/local/bin` and
`/opt/homebrew/bin`. With a copy somewhere else:

```
$ export CODEOSX_PQPIPE=/path/to/pqpipe
```

## 2. Check that pqpipe reaches the API

This is how CodeOSX runs it:

```
$ printf 'GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n\r\n' | pqpipe -v api.anthropic.com:443 2>&1 | head -4
pqpipe: connected to api.anthropic.com:443 (160.79.104.10), name api.anthropic.com
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 3 certificates sent, 2 verified up to anchor "GTS Root R4"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
HTTP/1.1 401 Unauthorized
```

`401 Unauthorized` is right here: the request had no API key. If you
see an error instead, see [Troubleshooting](troubleshoot.md).

## 3. Choose when CodeOSX uses pqpipe

`CODEOSX_TLS` decides:

| Value | CodeOSX uses |
|---|---|
| `auto` (default) | the Mac's TLS; pqpipe for the rest of the session if the Mac's TLS fails in TLS itself before any connection through it has worked |
| `pqpipe` | always pqpipe |
| `system` | never pqpipe |

For post-quantum key exchange on a Mac whose own TLS lacks it (anything
before macOS 26), set:

```
$ export CODEOSX_TLS=pqpipe
```

In CodeOSX, `/status` shows the provider in use, for example
`pqpipe, TLS 1.3, X25519MLKEM768 (/usr/local/bin/pqpipe)`. If it shows
`secp384r1` instead, the server fell back to classical key exchange.

## Behind a TLS-inspecting proxy

pqpipe does not use the Mac's keychain. Give it the proxy's CA
certificate; CodeOSX passes its environment on to pqpipe:

```
$ export PQPIPE_CA_FILE=/path/to/proxy-ca.pem
```

See [Trust a private CA](trust-a-private-ca.md).

## What CodeOSX relies on

The exact interface between the two programs is in
[CodeOSX interface](../reference/codeosx-interface.md).
