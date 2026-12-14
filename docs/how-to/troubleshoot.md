# Troubleshoot a failed connection

Find the message pqpipe printed, then follow its section. Every message
pqpipe can print is listed here. Messages after the first ones start
with `pqpipe: HOST:PORT:`; that prefix is left out below.

Two quick checks help in most cases:

```
$ date -u                # is the clock right? certificates depend on it
$ pqpipe -v example.com </dev/null
```

If example.com works, pqpipe itself is fine and the problem is the
server you are trying to reach.

## Usage and configuration (exit status 2)

### The usage text

pqpipe printed its help because an argument was wrong: no host, two
hosts, an unknown option (`-x`), combined options (`-vn`), or `-c` or
`-n` without a value. Compare your command with
[the synopsis](../reference/cli.md#synopsis).

### `bad address: ARG`

A `[` without a closing `]`, or text after `]` other than `:PORT`.
Write IPv6 addresses as `[2001:db8::1]:443`.

### `bad host name`

The host is empty or longer than 255 bytes.

### `bad port: PORT`

The port is not a number from 1 to 65535.

```
$ pqpipe example.com:0
pqpipe: bad port: 0
```

### `bad timeout: SEC`

The `-t` timeout is not a number from 1 to 3600 seconds.

### `host is an IP address; give the certificate's DNS name with -n: HOST`

pqpipe checks certificates by DNS name only. Give the name the
certificate was issued for. See [Connect by IP address](connect-by-ip.md).

```
$ pqpipe 127.0.0.1
pqpipe: host is an IP address; give the certificate's DNS name with -n: 127.0.0.1
```

### `bad server name (1 to 253 characters)`

The `-n` value is empty, longer than 253 bytes, or contains whitespace
or control characters.

### `out of memory`

pqpipe could not allocate its trust store. Free memory and try again.

### `cannot load system CA bundle`

`-S` was given, but pqpipe could not find a readable PEM bundle at any
of the standard POSIX locations (`/etc/ssl/cert.pem`,
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
`/etc/ssl/ca-bundle.pem`, `/usr/local/share/certs/ca-root-nss.crt`).
Pass the bundle explicitly with `-c` instead.

### `cannot open CA file PATH`

The file given with `-c`, or in `PQPIPE_CA_FILE`, does not exist or
cannot be read. Check the path and permissions. If you did not pass
`-c`, check `echo "$PQPIPE_CA_FILE"`.

### `no usable certificates in CA file PATH`

The file has no PEM certificate pqpipe can use. It must contain
`-----BEGIN CERTIFICATE-----` blocks with ECDSA P-256, P-384 or RSA
(2048–4096 bit) keys. A DER file must be converted first:

```
$ openssl x509 -inform DER -in ca.cer -out ca.pem
```

## Connection (exit status 1)

### `cannot resolve host`

The name lookup failed. Check the spelling and your network. The default
build looks up IPv4 addresses only: a host with only IPv6 addresses
needs a build with `make IPV6=1` (then the message includes the
resolver's reason).

```
$ pqpipe nonexistent.invalid
pqpipe: nonexistent.invalid:443: cannot resolve host
```

### `cannot connect: REASON`

No address accepted the TCP connection. `Connection refused` means
nothing listens on that port; a long wait then `Operation timed out`
means a firewall drops the packets. Pass `-t SEC` to set a connect and
handshake timeout.

```
$ pqpipe -n x 127.0.0.1:1
pqpipe: 127.0.0.1:1: cannot connect: Connection refused
```

### `cannot configure socket: REASON`

`fcntl` failed when switching the connected socket to non-blocking mode
for the relay loop.

### `I/O error`

Reading from or writing to the socket failed during the session
(for example, the connection was reset or the `-t` timeout elapsed).

### `connection closed without close_notify`

The server closed TCP while pqpipe still had its input open (or `-s`
was passed), without ending TLS properly. The data received so far may
be truncated. Either the server or a middlebox dropped the connection,
or the server does not speak TLS on that port.

### `select failed: REASON`

The operating system refused the wait for input (for example, the
socket descriptor exceeded `FD_SETSIZE`). This should not happen;
please report it with the reason.

### `read from stdin failed: REASON`

Reading from standard input failed during the relay loop. pqpipe sent
`close_notify` and exited with status 1.

### `write to stdout failed: REASON`

pqpipe could not write to its standard output (for example, the disk is
full). If the reader of stdout simply went away (`| head`), pqpipe exits
1 without this message.

## TLS (exit status 1)

### `server sent fatal alert N (NAME)`

The server refused the connection. Common cases:

- `40 (handshake_failure)`: the server has no parameter in common with
  pqpipe (for example, `-P` was passed and the server supports neither
  X25519MLKEM768 nor secp384r1, or the server requires an unsupported
  signature scheme such as Ed25519 or P-521). See
  [Check that a server supports post-quantum TLS](check-post-quantum.md).
- `70 (protocol_version)`: the server does not support TLS 1.3. pqpipe
  refuses TLS 1.2 and earlier by design.
- Other alerts (`42 bad_certificate`, `112 unrecognized_name`, ...):
  usually mean the server name is wrong; try `-n` with the name the
  server expects.

### `no common parameters (protocol version, cipher suite or key exchange group)`

The server answered with something pqpipe did not offer: TLS 1.2, an
unsupported cipher suite or group, or a HelloRetryRequest asking for an
unoffered group (such as `x25519` or `secp256r1` when `-P` is active).

### `unsupported server certificate key type`

The server's leaf certificate uses a key type pqpipe does not support
for TLS 1.3 `CertificateVerify` (pqpipe supports ECDSA P-256, ECDSA
P-384, and RSA 2048–4096 bit keys).

### `protocol error (malformed or unexpected message)`

The server sent something pqpipe does not accept: a malformed message,
a CertificateRequest (client certificates are not supported), an
extension pqpipe did not ask for, or not TLS at all. If you control the
server, check its log. Also check that the port really speaks TLS.

### `record authentication failed`

A record did not decrypt. Either the data was changed on the way (an
attacker or a broken middlebox) or the server has a bug. Try again from
another network. Do not ignore it if it repeats.

### `server signature (CertificateVerify) invalid`

The server does not hold the private key of its certificate, or the
handshake was tampered with. Treat this as an attack until you know
otherwise.

### `server Finished verification failed`

The handshake was tampered with or the server has a bug. Treat this as
an attack until you know otherwise.

### `cannot read /dev/urandom`

pqpipe needs `/dev/urandom` for its keys. Check that the device exists
and can be read (`head -c 16 /dev/urandom | od -x`). In a chroot,
create it.

## Certificates (exit status 1)

### `certificate expired or not yet valid (check the system clock)`

First check your clock (`date -u`). If the clock is right, the server's
certificate, or one of its intermediates, has expired.

```
$ pqpipe expired.x2.test-certs.letsencrypt.org
pqpipe: expired.x2.test-certs.letsencrypt.org:443: certificate expired or not yet valid (check the system clock)
```

### `certificate not trusted (no path to a trust anchor)`

The server's chain does not lead to one of the
[embedded roots](../reference/trust-anchors.md), the system CA bundle
(if `-S` was passed), or a certificate you gave with `-c`.

```
$ pqpipe valid.ye.test-certs.letsencrypt.org
pqpipe: valid.ye.test-certs.letsencrypt.org:443: certificate not trusted (no path to a trust anchor)
```

Causes:

- The site uses another root. Try `-S` (to include the system CA bundle)
  or add that root with `-c`; see
  [Trust a private CA](trust-a-private-ca.md).
- A TLS-intercepting proxy or antivirus replaces certificates. Add the
  proxy's CA certificate with `-c`.
- The server does not send its intermediate certificate, or sends the
  chain out of order. pqpipe neither fetches nor reorders certificates.
  Fix the server, or add the intermediate with `-c`.

### `certificate does not match the host name`

The certificate is not for the name pqpipe checked. pqpipe uses only
the certificate's DNS names (subjectAltName), not its common name. Check
the name, or pass the right one with `-n`.

### `certificate rejected (malformed, unsupported or constraint violated)`

A certificate broke one of [the rules](../reference/certificates.md):
for example a CA without basicConstraints, a leaf without serverAuth in
extKeyUsage, an unknown critical extension (nameConstraints included),
or an unsupported X.509 certificate signature algorithm (such as
Ed25519 or P-521). If you run the CA, reissue the certificate within
those rules.
