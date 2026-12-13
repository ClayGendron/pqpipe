# Add, remove or replace an embedded trust anchor

*For maintainers.* The embedded roots are PEM files in `anchors/`,
compiled into `src/anchors_data.h`. Users can always add roots with
`-c`, so keep the embedded list short: only roots that the servers
pqpipe is meant for (above all api.anthropic.com) chain to, and their
direct successors.

## Before you change the list

- Use the root's certificate as published by its operator, and check
  its SHA-256 fingerprint against the operator's page and a public root
  program (for example, Mozilla's CCADB).
- The key must be ECDSA P-256 or P-384 or RSA, the kinds
  `src/x509.c` accepts. Prefer P-384.
- Find a public server that chains to it, for `make test-net` or a
  manual check.

## Add or replace an anchor

1. Put the PEM file in `anchors/`, named after the certificate's common
   name with spaces replaced by `_`.
2. Check its fingerprint:

   ```
   $ openssl x509 -in anchors/GTS_Root_R4.pem -outform DER | shasum -a 256
   349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d  -
   ```

3. Regenerate the header:

   ```
   $ make anchors
   python3 scripts/gen_anchors.py anchors/*.pem > src/anchors_data.h
   ```

4. Update the table in `docs/reference/trust-anchors.md`, the anchor
   count in `tests/libcheck.c` and `tests/unit.c` (they check that 4
   anchors load), `README.md` and `CHANGELOG.md`.
5. Run `make test` and `make test-net`, and connect to a server that
   uses the new root with `pqpipe -v`.

## Remove an anchor

Delete its file from `anchors/`, then do steps 3 to 5.

## Dates to watch

| Event | Date |
|---|---|
| GTS Root R3 and R4 expire | 2036-06-22 |
| ISRG Root X2 expires | 2040-09-17 |
| SSL.com TLS ECC Root CA 2022 expires | 2046-08-19 |
| Chrome stops trusting P-256 CA keys in its root store (planned) | 2027-03-15 |

Google's intermediate WE1, which api.anthropic.com uses under GTS Root
R4, has a P-256 key. When Google moves api.anthropic.com to another
intermediate or root, check that it still chains to an embedded anchor.

Let's Encrypt's next ECDSA hierarchy (ISRG Root YE) is not embedded:
`make test-net` checks that `valid.ye.test-certs.letsencrypt.org` is
refused. When Let's Encrypt starts issuing from it by default, add it,
and change that test.
