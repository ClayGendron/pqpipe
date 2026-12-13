# Certificate validation rules

Exactly what `src/x509.c` checks, in order. The model follows BearSSL's
`x509_minimal`: the chain is used as sent, and the first trust anchor
that verifies wins.

## Inputs

- The certificates from the server's Certificate message, leaf first, at
  most 8 (later ones are ignored).
- The server name (`-n`, else the host).
- The current time, `time(NULL)`.
- The trust store: the [embedded anchors](trust-anchors.md) plus any
  certificates from `-c` / `PQPIPE_CA_FILE`.

## Parsing (every certificate that is examined)

- DER only: definite lengths of 1 to 3 length bytes, minimal encoding,
  every length inside its parent.
- Certificate = TBSCertificate, signatureAlgorithm, signature BIT STRING
  (no unused bits), nothing after.
- Signature algorithm: ecdsa-with-SHA256, ecdsa-with-SHA384 (no
  parameters), sha256WithRSAEncryption, sha384WithRSAEncryption (NULL
  parameters or none). Anything else is refused. The algorithm inside
  the TBSCertificate must be byte-identical to the outer one.
- Version v1, v2 or v3. issuerUniqueID and subjectUniqueID are skipped
  (v2 and v3). Extensions only in v3.
- Validity: UTCTime (`YYMMDDHHMMSSZ`, years 50 to 99 mean 19xx) or
  GeneralizedTime (`YYYYMMDDHHMMSSZ`), `Z` form with seconds only, valid
  calendar dates (leap years included).
- Public key: id-ecPublicKey on P-256 (65-byte uncompressed point) or
  P-384 (97 bytes), or rsaEncryption (positive modulus and exponent; no
  minimum size; BearSSL verifies up to 4096 bits).
- Extensions: an empty extensions list is refused. Of the id-ce
  extensions, four are read: keyUsage (2.5.29.15), subjectAltName
  (2.5.29.17), basicConstraints (2.5.29.19), extKeyUsage (2.5.29.37).
  A duplicate of one of these four is refused. Any other extension
  marked critical is refused (this includes nameConstraints and
  certificatePolicies). Other non-critical extensions are ignored.
- basicConstraints pathLenConstraint: 0 to 127.

Any parsing failure is `PQPIPE_E_X509_BAD`.

Certificates loaded into the trust store (`-c`, `PQPIPE_CA_FILE`,
`pqpipe_trust_add_*`) are parsed the same way, except that their own
signature algorithm may be anything, since that signature is never
checked. Only the subject DN, the public key and the cA flag are kept.

## Leaf checks

In this order:

1. The leaf parses (else `X509_BAD`).
2. Now is within notBefore..notAfter, both inclusive (else
   `X509_EXPIRED`).
3. The server name matches a dNSName in subjectAltName (else
   `X509_NAME`):
   - ASCII case-insensitive, exact length;
   - a pattern starting with `*.` matches exactly one leftmost label:
     `*.example.com` matches `a.example.com`, not `example.com` or
     `a.b.example.com`;
   - a wildcard pattern must have a dot after `*.` (no `*.com`);
   - `*` anywhere else is an ordinary character;
   - no subjectAltName, or one that does not parse, never matches;
   - the subject common name is never used; iPAddress entries are
     ignored; IDNA is not interpreted; a trailing dot is not removed.
4. If keyUsage is present, digitalSignature must be set; if
   extKeyUsage is present, it must contain serverAuth or
   anyExtendedKeyUsage (else `X509_BAD`). basicConstraints of the leaf
   is not checked.

## Direct trust (pinned leaf)

If a trust store entry is a non-CA certificate whose subject DN (byte
for byte) and public key equal the leaf's, the chain is accepted here.
The leaf's signature is not checked. Steps 2 to 4 above still apply.

## Path building

Starting with the leaf, for each certificate `cur` (at most 8 steps):

1. If a CA anchor's DN equals `cur`'s issuer DN byte for byte, and that
   anchor's key verifies `cur`'s signature, the chain is accepted. The
   first such anchor wins; certificates after `cur` are never parsed.
2. Otherwise the next certificate sent, `up`, must exist (else
   `X509_UNTRUSTED`) and parse (else `X509_BAD`).
3. `up`'s subject DN must equal `cur`'s issuer DN byte for byte (else
   `X509_UNTRUSTED`). The chain is never reordered, and missing
   intermediates are never fetched.
4. `up` must be v3 with basicConstraints cA true, keyCertSign set if
   keyUsage is present, and pathLenConstraint (if any) at least the
   number of intermediates below it (else `X509_BAD`).
5. Now must be within `up`'s validity (else `X509_EXPIRED`).
6. `up`'s key must verify `cur`'s signature (else `X509_UNTRUSTED`).
7. `cur` = `up`; repeat.

Signatures are verified with BearSSL's i31 code: ECDSA on P-256 and
P-384 (an RSA key never verifies an ECDSA signature and the reverse),
RSA PKCS#1 v1.5 with the SHA-256 or SHA-384 DigestInfo.

## Not checked

- Trust anchors' own validity dates, key usage and constraints.
- Revocation (OCSP, CRL) and Certificate Transparency.
- Non-critical nameConstraints (a CA constrained that way is not
  restricted). Critical nameConstraints are refused, so constrained CAs
  fail closed.
- Policy constraints and certificate policies.
- Minimum RSA key size.
- The key size or curve of CA keys beyond the list above: P-256 CA keys
  are accepted. (Chrome plans to distrust P-256 CA keys in Web PKI
  chains from 15 March 2027; see
  [the December 2026 context](../explanation/december-2026.md).)
- 32-bit `time_t`: after 2038 the current time cannot be represented.

## After validation

The leaf key must be ECDSA P-256 or P-384, since it signs the
CertificateVerify (else `PQPIPE_E_KEYTYPE`). See the
[protocol profile](protocol.md).
