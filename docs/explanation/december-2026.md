# The December 2026 changes

In early December 2026, three announcements changed the outlook for
TLS key exchange and certificates. This page sets out what they say,
what pqpipe already does, and what is open. It separates what the
sources say from what others have reported about them.

## What was announced

### NSA advisory, 1 December 2026

The NSA published a cybersecurity advisory urging organisations to
"immediately accelerate the transition to PQC"
([PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)).
For hybrid key exchange in TLS it says to "configure according to IETF
RFC 10024", the standard for X25519MLKEM768 and related groups. It
treats elliptic curves other than P-384 and P-521 for ECDH and ECDSA,
and EdDSA, as not approved, and names RSA 3072 or P-384 for roots.
For US national security systems, CNSA 2.0 still requires ML-KEM-1024
in the end.

The advisory is dated 1 December; most commentary, including Filippo
Valsorda's analysis
([words.filippo.io/nsa-advisory](https://words.filippo.io/nsa-advisory)),
appeared on 2 December.

### Chrome, 3 December 2026 (updated 11 December)

The Chrome security team announced
([blog post](https://blog.google/security/keeping-https-connections-safe-in-chrome/))
that "as of March 15, 2027, Chrome intends to stop trusting
Certification Authority (CA) keys using ECDSA P-256 (secp256r1)" in
chains to roots in the Chrome Root Store. Privately trusted roots
(enterprise and local PKI) are not affected. The post recommends
X25519MLKEM768 for key exchange.

Reported by others, not confirmed in Chrome's post: that Microsoft Edge
will follow the same plan, and which public intermediates are affected,
Google's own WE1 among them. A widely cited third-party analysis
could not be found when this page was written; this page relies on
Chrome's post only.

### Mozilla, 3 December 2026

Mozilla announced
([blog post](https://blog.mozilla.org/en/mozilla/post-quantum-transition/))
that Firefox will "continue to prefer X25519MLKEM768 where possible, but
promote the use of the stronger P-384 elliptic curve ahead of X25519
and P-256 where hybrid PQ is unavailable." The post names no Firefox
version.

### Background

- RFC 10024 (August 2026) standardises X25519MLKEM768 for TLS 1.3. It
  was draft-ietf-tls-ecdhe-mlkem until then; pqpipe implements the same
  wire format (group 0x11EC, ML-KEM share first).
- Apple's iOS, iPadOS, macOS Tahoe and visionOS 26 offer
  X25519MLKEM768 by default (Apple support article 122756).

## How pqpipe lines up

| Recommendation | pqpipe |
|---|---|
| Hybrid key exchange per RFC 10024 | `X25519MLKEM768` is the only key share pqpipe sends in its initial ClientHello. |
| Fall back to P-384, not X25519 or P-256 | By default `secp384r1` is preferred first on fallback, with `x25519` and `secp256r1` allowed for general interoperability; pass `-P` (`PQPIPE_F_STRICT_GROUPS`) to restrict fallback strictly to `secp384r1`. |
| P-384 (or RSA 2048/4096) roots | None of the 22 embedded roots use P-256 keys (all are P-384 or RSA-2048/4096). |
| No P-256 CA keys in public chains (Chrome, from March 2027) | **Not enforced.** pqpipe accepts P-256 keys anywhere in the chain. |
| ML-KEM-1024 (CNSA 2.0) | Not supported. pqpipe uses ML-KEM-768. |

pqpipe's design came before these announcements; they confirm its
choice of groups.

## What is open

**P-256 CA keys.** api.anthropic.com, the server CodeOSX uses, chains
today through Google's intermediate WE1, which has a P-256 key, to GTS
Root R4 (checked on 13 December 2026). If pqpipe refused P-256 CA keys
now, it could not reach api.anthropic.com. Google will have to move such
sites to other intermediates before Chrome's date. Once
api.anthropic.com no longer uses a P-256 intermediate, pqpipe could
refuse P-256 CA keys in chains to its embedded roots, keeping them for
private CAs given with `-c`, as Chrome does. This is not decided.

**Server signatures with P-256.** The NSA advisory's curve list also
covers the server's own ECDSA key, which signs the handshake. pqpipe
accepts P-256 and P-384 server keys; most public servers use P-256.
Refusing P-256 there would cut pqpipe off from most servers today.

**ML-KEM-1024.** CNSA 2.0 systems will need it. RFC 10024 defines a
hybrid of P-384 and ML-KEM-1024 (SecP384r1MLKEM1024). pqpipe does not
implement it; mlkem-native supports ML-KEM-1024, at a cost in size.
