# Your first post-quantum connection

In this tutorial you build pqpipe, connect to a web server with
post-quantum key exchange, read what pqpipe tells you about the
connection, and see what happens when a server cannot do post-quantum
TLS. It takes about ten minutes.

You need a Mac (or another Unix system) with a C compiler, `make`, `git`
and an Internet connection.

## 1. Build pqpipe

```
$ git clone https://github.com/ClayGendron/pqpipe
$ cd pqpipe
$ make
```

`make` prints one line per file it compiles and finishes in under a
minute. Check the result:

```
$ ./pqpipe -V
pqpipe 0.1.0-dev
```

You will run `./pqpipe` from this directory in the rest of the
tutorial; nothing needs to be installed.

## 2. Make a request

pqpipe connects to a server, then sends whatever it reads on its
standard input and prints whatever the server sends back. Ask
example.com for its home page headers, with HTTP:

```
$ printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | ./pqpipe example.com
HTTP/1.1 200 OK
Date: Sun, 13 Dec 2026 20:53:27 GMT
Content-Type: text/html; charset=utf-8
Connection: close
Server: cloudflare
...
```

The `HTTP/1.1 200 OK` came from the server over TLS 1.3. pqpipe itself
printed nothing: on success its standard output is exactly the server's
data.

## 3. See how the connection was protected

Add `-v`. pqpipe now reports on standard error:

```
$ printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | ./pqpipe -v example.com
pqpipe: connected to example.com:443 (104.20.23.154), name example.com
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 4 certificates sent, 3 verified up to anchor "SSL.com TLS ECC Root CA 2022"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
HTTP/1.1 200 OK
...
pqpipe: closed by the server (TCP close after our close_notify)
```

Read it line by line:

1. pqpipe connected to address 104.20.23.154 (yours may differ) and checks the
   certificate for the name example.com.
2. **`group X25519MLKEM768`**: the key exchange combined classical
   X25519 with ML-KEM-768, a post-quantum algorithm. Someone who records
   this connection cannot decrypt it later, even with a quantum
   computer, unless both algorithms are broken.
3. The server sent 4 certificates. pqpipe checked 3 of them, up to a
   root it trusts, "SSL.com TLS ECC Root CA 2022". The server proved it
   owns the certificate with an ECDSA P-256 signature.
4. The last line shows how the connection ended.

## 4. Require post-quantum or P-384 with `-P`

By default pqpipe falls back to classical `x25519` or `secp256r1` so
general-purpose servers like `github.com` work out of the box. Pass
`-P` to restrict key exchange strictly to `X25519MLKEM768` and
`secp384r1`:

```
$ ./pqpipe -P github.com </dev/null
pqpipe: github.com:443: server sent fatal alert 40 (handshake_failure)
$ echo $?
1
```

With `-P`, pqpipe offered only the post-quantum hybrid (and, if asked,
the classical `secp384r1` curve). Because the server does not support
either, it ended the handshake and nothing was sent.

## 5. See a certificate check fail

pqpipe refuses certificates it cannot trust. Let's Encrypt runs a test
site with an expired certificate:

```
$ ./pqpipe expired.x2.test-certs.letsencrypt.org </dev/null
pqpipe: expired.x2.test-certs.letsencrypt.org:443: certificate expired or not yet valid (check the system clock)
```

## What you did

You built pqpipe, made a request over TLS 1.3 with post-quantum key
exchange, read the `-v` report, and saw two kinds of refusal.

Next:

- [Use pqpipe from your program](from-your-program.md), the next
  tutorial.
- [Check that a connection is post-quantum](../how-to/check-post-quantum.md).
- [Install pqpipe](../how-to/install.md) so that it is on your `PATH`.
- [Why pqpipe works this way](../explanation/design.md).
