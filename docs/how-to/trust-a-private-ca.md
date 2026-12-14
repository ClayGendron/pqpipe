# Trust a private CA or a corporate proxy

pqpipe trusts [22 embedded public roots](../reference/trust-anchors.md)
(plus the system CA bundle if you pass `-S`). To reach a server whose
certificate comes from another CA (your own CA, a company CA, a
TLS-intercepting proxy, or a public root that is not embedded), give
pqpipe that CA's certificate. The certificates you add **extend** the
embedded roots; they do not replace them.

## With a CA certificate you already have

You need the CA certificate in PEM form (it starts with
`-----BEGIN CERTIFICATE-----`). A file may hold several certificates.

For one command:

```
$ echo hello | pqpipe -v -c ca.pem -n test.internal 127.0.0.1:8443
pqpipe: connected to 127.0.0.1:8443 (127.0.0.1), name test.internal
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 1 certificates sent, 1 verified up to anchor "Example Private CA"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
olleh
pqpipe: closed by the server (close_notify)
```

For every command, including pqpipe started by CodeOSX:

```
$ export PQPIPE_CA_FILE=$PWD/ca.pem
$ echo hello | pqpipe -n test.internal 127.0.0.1:8443
olleh
```

Put the `export` in your shell's start-up file to keep it. `-c`
overrides `PQPIPE_CA_FILE` for one command.

Convert other formats first:

```
$ openssl x509 -inform DER -in ca.cer -out ca.pem       # DER (.cer, .crt)
```

On macOS you can export a CA from Keychain Access (File > Export Items,
format "Privacy Enhanced Mail (.pem)").

## Pin one server's certificate instead of a CA

If the file holds a certificate that is not a CA (`basicConstraints`
absent or `CA:FALSE`), pqpipe pins **exactly that certificate** by its
DER SHA-256 digest. Its dates and name are still checked, and it cannot
vouch for any other certificate or server name. Note that OpenSSL 3's
`openssl req -x509` defaults to `CA:TRUE`; pass
`-addext basicConstraints=critical,CA:FALSE` when making a self-signed
leaf you intend to pin.

```
$ echo hello | pqpipe -v -c server.pem -n test.internal 127.0.0.1:8443
pqpipe: connected to 127.0.0.1:8443 (127.0.0.1), name test.internal
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
pqpipe: chain: 1 certificates sent, 1 verified up to anchor "test.internal"; leaf ECDSA P-256, signature ecdsa_secp256r1_sha256
olleh
pqpipe: closed by the server (close_notify)
```

## Make a test CA and server

To try this out, or to run your own server for pqpipe, make a CA and a
server certificate with OpenSSL 3.5 or later (for the server's
X25519MLKEM768 support). pqpipe accepts ECDSA (P-256 or P-384) or RSA
(2048–4096 bit) server keys with the server name in subjectAltName.

```
$ openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes \
    -keyout ca.key -out ca.pem -days 3650 -subj "/CN=Example Private CA" \
    -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign
$ openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout server.key -out server.csr -subj "/CN=test.internal"
$ printf 'subjectAltName = DNS:test.internal\nextendedKeyUsage = serverAuth\nkeyUsage = critical, digitalSignature\n' > server.ext
$ openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -out server.pem -days 90 -extfile server.ext
Certificate request self-signature ok
subject=CN=test.internal
```

Start a test server that echoes each line reversed:

```
$ openssl s_server -accept 127.0.0.1:8443 -cert server.pem -key server.key \
    -groups X25519MLKEM768:secp384r1 -rev -quiet
```

Without `-c`, pqpipe refuses it; with `-c ca.pem` it connects (output
above):

```
$ echo hello | pqpipe -n test.internal 127.0.0.1:8443
pqpipe: 127.0.0.1:8443: certificate not trusted (no path to a trust anchor)
```

If your server sends an intermediate CA, give its certificate to
`s_server` with `-cert_chain intermediate.pem`; pqpipe does not fetch
missing intermediates.

## If it still fails

- `certificate not trusted`: the file does not hold the CA at the top of
  the server's chain, or the server leaves out an intermediate.
- `certificate rejected`: the CA certificate or the server certificate
  breaks a [rule](../reference/certificates.md), often a missing
  basicConstraints on the CA, or a critical extension pqpipe does not
  know.
- `unsupported server certificate key type`: the server uses an
  unsupported leaf key type (such as Ed25519 or P-521); use ECDSA
  P-256/P-384 or RSA 2048–4096.

See [Troubleshooting](troubleshoot.md) for every message.
