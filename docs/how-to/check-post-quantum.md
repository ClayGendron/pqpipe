# Check that a connection is post-quantum

pqpipe offers only X25519MLKEM768 in its first ClientHello. A server
without it can still ask for secp384r1, which is classical. `-v` tells
you which one you got.

## Check one server

```
$ pqpipe -v example.com </dev/null 2>&1 | grep group
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
```

- `group X25519MLKEM768 (0x11ec)`: post-quantum hybrid key exchange.
- `group secp384r1 (0x0018)`: classical key exchange. The server asked
  for it with a HelloRetryRequest. Someone who records the traffic and
  later has a quantum computer could decrypt it.
- An error such as `server sent fatal alert 40 (handshake_failure)`: the
  server has neither group (or lacks TLS_CHACHA20_POLY1305_SHA256, or
  has an RSA certificate). pqpipe sends nothing in that case.

## Refuse anything but post-quantum

pqpipe has no option to refuse secp384r1. In a script, check the `-v`
line before you trust the session:

```sh
#!/bin/sh
# pq-only HOST: print the server's reply only if the key exchange was post-quantum
err=$(mktemp)
out=$(printf 'HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$1" | pqpipe -v "$1" 2>"$err")
if grep -q 'group X25519MLKEM768 ' "$err"; then
    printf '%s\n' "$out"
else
    echo "not post-quantum:" >&2
    cat "$err" >&2
    rm -f "$err"
    exit 1
fi
rm -f "$err"
```

The data has been exchanged by the time you check, so do not send
secrets this way. A program that must not send anything over a classical
connection should wait for the `TLS 1.3` line before it writes; see
[Use pqpipe from your program](../tutorials/from-your-program.md). With
the library, check `conn.info.group` after `pqpipe_handshake`.

## Check a server with OpenSSL

With OpenSSL 3.5 or later you can ask a server directly:

```
$ openssl s_client -connect api.anthropic.com:443 -groups X25519MLKEM768 -tls1_3 -brief </dev/null 2>&1 | grep -E 'Protocol|group'
Protocol version: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
```

pqpipe also requires TLS_CHACHA20_POLY1305_SHA256 and an ECDSA
certificate; add `-ciphersuites TLS_CHACHA20_POLY1305_SHA256` to check
the suite too. On macOS 26, `nscurl --tls-diagnostics` shows the same
from Apple's TLS stack.
