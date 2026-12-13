# Embedded trust anchors

pqpipe has four roots built in. All four have ECDSA P-384 keys. They
live as PEM files in `anchors/` and are compiled into
`src/anchors_data.h` by `scripts/gen_anchors.py` (`make anchors`).
`make test` checks that the header regenerates byte for byte.

| Anchor (common name) | Operator | Key | Not after | SHA-256 of the certificate (DER) |
|---|---|---|---|---|
| GTS Root R3 | Google Trust Services | P-384 | 2036-06-22 00:00:00 UTC | `34D8A73EE208D9BCDB0D956520934B4E40E69482596E8B6F73C8426B010A6F48` |
| GTS Root R4 | Google Trust Services | P-384 | 2036-06-22 00:00:00 UTC | `349DFA4058C5E263123B398AE795573C4E1313C83FE68F93556CD5E8031B3C7D` |
| ISRG Root X2 | Internet Security Research Group (Let's Encrypt) | P-384 | 2040-09-17 16:00:00 UTC | `69729B8E15A86EFC177A57AFB7171DFC64ADD28C2FCA8CF1507E34453CCB1470` |
| SSL.com TLS ECC Root CA 2022 | SSL Corporation | P-384 | 2046-08-19 16:33:47 UTC | `C32FFD9F46F936D16C3673990959434B9AD60AAFBB9E7CF33654F144CC1BA143` |

Only the subject DN and public key of each are compiled in. pqpipe does
not check an anchor's own dates or extensions.

## Why these four

| Anchor | Reason |
|---|---|
| GTS Root R4 | api.anthropic.com, the server CodeOSX talks to, chains to it (through the intermediate WE1). So do www.google.com and www.cloudflare.com (checked 2026-12-13). |
| GTS Root R3 | Google Trust Services' other ECDSA root, so that a move from R4 to R3 does not break connections. No site in the tests chains to it today. |
| ISRG Root X2 | Let's Encrypt's ECDSA root (letsencrypt.org; `valid.x2.test-certs.letsencrypt.org` in `make test-net`). |
| SSL.com TLS ECC Root CA 2022 | example.com chains to it (checked 2026-12-13). |

The list is deliberately short: it covers the servers above and
nothing else. It has no RSA roots and no P-256 roots (Chrome plans to
stop trusting P-256 CA keys in March 2027). Sites under other roots
need `-c` with their root; see
[Trust a private CA](../how-to/trust-a-private-ca.md).

To check the fingerprint of an anchor file:

```
$ openssl x509 -in anchors/GTS_Root_R4.pem -outform DER | shasum -a 256
349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d  -
```

To change the list, see
[Maintain the trust anchors](../how-to/maintain-trust-anchors.md).
