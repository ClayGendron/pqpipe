# What pqpipe protects against

## The threat: record now, decrypt later

Encrypted traffic can be recorded today and kept. If a large quantum
computer is built later, it could break the elliptic-curve key exchange
that protects almost all TLS connections today, and decrypt the
recordings. For data that must stay secret for years (source code,
business plans, personal data, conversations with an AI model), the
danger exists now, even though no such computer does.

pqpipe's answer is the key exchange **X25519MLKEM768**. Each connection
derives its keys from two secrets at once:

- X25519, the classical elliptic-curve exchange used by most TLS today;
- ML-KEM-768, a post-quantum key encapsulation standardised by NIST as
  FIPS 203.

The two secrets are concatenated and fed into TLS 1.3's key schedule.
An attacker must break **both** to recover the keys. If ML-KEM turns out
to have a flaw, X25519 still protects the connection as well as today's
TLS does; if a quantum computer breaks X25519, ML-KEM still protects it.

## What is still classical: authentication

The server proves who it is with a certificate chain and a signature.
These are ECDSA (and RSA in the chain), not post-quantum, because the
public certificate system has no post-quantum certificates yet.

That matters less than it sounds. Authentication has to hold only
**during** the handshake. A future quantum computer cannot go back and
impersonate a server in a connection that already happened. An attacker
with a quantum computer **at the time of the connection** could
impersonate the server, but such an attacker does not exist today. When
post-quantum certificates arrive, authentication needs an upgrade too.

## Classical fallback and strict mode (`-P`)

If a server does not support `X25519MLKEM768`, it can ask pqpipe via a
HelloRetryRequest to retry with a classical group (`secp384r1`,
`x25519`, or `secp256r1`, in that preference order). That connection is
**not** protected against record-now-decrypt-later. `-v` shows the
negotiated group (for example `group x25519`), and the library reports
it in `info.group`.

Pass `-P` (or `PQPIPE_F_STRICT_GROUPS` in `pqpipe_handshake_opts`) to
forbid `x25519` and `secp256r1` and allow only `X25519MLKEM768` and
`secp384r1`.

## Downgrade attacks

Could an attacker on the network force the fallback, by pretending the
server asked for secp384r1? No. TLS 1.3 includes every handshake
message in a transcript that the server signs and both sides check
(the Finished messages). A forged retry request leaves the two sides
with different transcripts, so the handshake fails and pqpipe refuses
the connection. The test
suite checks this with a man-in-the-middle proxy (`tests/mitm.py`,
cases `fake-hrr`).

An attacker who can impersonate the server (a stolen certificate key,
or a CA that misissues) can of course choose the fallback; that is the
classical-authentication limit above.

## What pqpipe does not protect against

- **Its own bugs.** pqpipe's protocol and certificate code is new and
  has not been reviewed by anyone else. See
  [Review pqpipe's security](../how-to/review-security.md).
- **A compromised computer.** pqpipe relays plaintext between your
  program and the network. Anyone who controls your machine sees it.
- **Revoked certificates.** pqpipe does not check revocation (OCSP,
  CRL). A server whose stolen key was revoked is still accepted until
  its certificate expires.
- **Traffic analysis.** TLS does not hide the server name (SNI is sent
  in clear), the timing or the sizes of messages.
- **Truncation when a server closes TCP early (without `-s`).** By
  default, TCP close after pqpipe has sent its own `close_notify` is
  accepted for HTTP/1.x compatibility; pass `-s` to require the server's
  `close_notify`. See [Closing a connection](closing.md).
- **Trust you add.** Every CA certificate you give with `-c` or
  `PQPIPE_CA_FILE` can vouch for any server name (a pinned non-CA leaf
  certificate is matched by its exact DER SHA-256 and its own SAN).
