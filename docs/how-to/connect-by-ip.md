# Connect by IP address or to a different name

pqpipe checks the server's certificate against a DNS name, never an IP
address. When the address you connect to is not the name on the
certificate, give the name with `-n`.

## Connect to an IP address

```
$ printf 'HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | pqpipe -n example.com 104.20.23.154 | head -1
HTTP/1.1 200 OK
```

Without `-n`, pqpipe refuses at once:

```
$ pqpipe 104.20.23.154
pqpipe: host is an IP address; give the certificate's DNS name with -n: 104.20.23.154
```

`-n` sets both the SNI name sent to the server and the name checked in
the certificate.

## Connect to an IPv6 address

Build with IPv6 support, then put the address in brackets. Here with
the test server and CA from [Trust a private CA](trust-a-private-ca.md),
listening on `[::1]:8443`:

```
$ make IPV6=1
$ echo hello | ./pqpipe -v -c ca.pem -n test.internal '[::1]:8443'
pqpipe: connected to ::1:8443 (::1), name test.internal
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 1 certificates sent, 1 verified up to anchor "Example Private CA"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
olleh
pqpipe: closed by the server (close_notify)
```

The default build resolves and connects over IPv4 only. There the same
command fails:

```
$ echo hello | pqpipe -c ca.pem -n test.internal '[::1]:8443'
pqpipe: ::1:8443: cannot resolve host
```

Host names with only IPv6 addresses need the `IPV6=1` build too.

## Connect through a tunnel or under another name

When you reach a server through an SSH tunnel or a port forward,
connect to the local end and give the server's real name with `-n`:

```
$ echo hello | pqpipe -c ca.pem -n test.internal localhost:8443
olleh
```

Use `-n` the same way when the name has a different address in your
network (split DNS), or to test a new server before you move its DNS
record.
