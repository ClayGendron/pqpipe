# Security

pqpipe is **experimental and has not been reviewed**. About 1,850 lines
of new protocol and certificate code (`src/tls.c`, `src/x509.c`) carry
the security of every connection. Do not rely on it where a failure
would be costly.

## Supported versions

There is no release yet. Fixes go to the `main` branch.

## Report a vulnerability

Report vulnerabilities privately through GitHub: on the repository
page, open **Security**, then **Report a vulnerability**. Do not open a
public issue, and do not post a crashing input publicly.

Include:

- the version (`pqpipe -V`) or commit, the platform and the compiler;
- what happens, and what should happen;
- if you can, a server, a command or a byte stream that reproduces it
  (a fuzz input from `build/fuzz/artifacts/` is ideal).

This is a one-person project. Expect an acknowledgement within a week.
Once a fix is ready, it is committed with a note in `CHANGELOG.md`.

Bugs in the vendored libraries also belong upstream:
[BearSSL](https://bearssl.org/) and
[mlkem-native](https://github.com/pq-code-package/mlkem-native/security).

## In scope

Anything that lets a network attacker:

- read or change the data in a connection;
- impersonate a server;
- make pqpipe use a key exchange other than X25519MLKEM768 or (when the
  server asks) secp384r1;
- crash pqpipe, or make it read or write out of bounds;
- make pqpipe accept a certificate that its
  [rules](docs/reference/certificates.md) say it must refuse.

## Known limits, not vulnerabilities by themselves

These are documented choices; see
[What pqpipe protects against](docs/explanation/threat-model.md) and
[Review pqpipe's security](docs/how-to/review-security.md):

- authentication is classical (ECDSA, RSA); no post-quantum certificates
  exist yet;
- the secp384r1 fallback is classical;
- no revocation checking (OCSP, CRL);
- no RSA-PSS, so servers with RSA certificates fail;
- P-256 CA keys are accepted;
- the end of a session is not authenticated when a server closes TCP
  after pqpipe's close_notify ([why](docs/explanation/closing.md)).

## Reviewing pqpipe

Reviews are very welcome. [Review pqpipe's security](docs/how-to/review-security.md)
has the checklist, file by file, with the known gaps marked.
