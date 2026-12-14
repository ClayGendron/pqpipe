# Embedded trust anchors

pqpipe has 22 long-lived public roots built in (P-384 and RSA-2048/4096,
no P-256 roots, valid through 2034–2046). They live as PEM files in
`anchors/` and are compiled into `src/anchors_data.h` by
`scripts/gen_anchors.py` (`make anchors`). `make test` checks that the
header regenerates byte for byte.

| Anchor (common name) | Operator | Key | Not after | SHA-256 of the certificate (DER) |
|---|---|---|---|---|
| Amazon Root CA 1 | Amazon | RSA-2048 | 2038-01-17 00:00:00 UTC | `8ECDE6884F3D87B1125BA31AC3FCB13D7016DE7F57CC904FE1CB97C6AE98196E` |
| Amazon Root CA 4 | Amazon | P-384 | 2040-05-26 00:00:00 UTC | `E35D28419ED02025CFA69038CD623962458DA5C695FBDEA3C22B0BFB25897092` |
| DigiCert Global Root G2 | DigiCert Inc | RSA-2048 | 2038-01-15 12:00:00 UTC | `CB3CCBB76031E5E0138F8DD39A23F9DE47FFC35E43C1144CEA27D46A5AB1CB5F` |
| DigiCert Global Root G3 | DigiCert Inc | P-384 | 2038-01-15 12:00:00 UTC | `31AD6648F8104138C738F39EA4320133393E3A18CC02296EF97C2AC9EF6731D0` |
| DigiCert TLS ECC P384 Root G5 | DigiCert, Inc. | P-384 | 2046-01-14 23:59:59 UTC | `018E13F0772532CF809BD1B17281867283FC48C6E13BE9C69812854A490C1B05` |
| DigiCert TLS RSA4096 Root G5 | DigiCert, Inc. | RSA-4096 | 2046-01-14 23:59:59 UTC | `371A00DC0533B3721A7EEB40E8419E70799D2B0A0F2C1D80693165F7CEC4AD75` |
| GTS Root R1 | Google Trust Services LLC | RSA-4096 | 2036-06-22 00:00:00 UTC | `D947432ABDE7B7FA90FC2E6B59101B1280E0E1C7E4E40FA3C6887FFF57A7F4CF` |
| GTS Root R3 | Google Trust Services LLC | P-384 | 2036-06-22 00:00:00 UTC | `34D8A73EE208D9BCDB0D956520934B4E40E69482596E8B6F73C8426B010A6F48` |
| GTS Root R4 | Google Trust Services LLC | P-384 | 2036-06-22 00:00:00 UTC | `349DFA4058C5E263123B398AE795573C4E1313C83FE68F93556CD5E8031B3C7D` |
| GlobalSign (Root CA - R6) | GlobalSign | RSA-4096 | 2034-12-10 00:00:00 UTC | `2CABEAFE37D06CA22ABA7391C0033D25982952C453647349763A3AB5AD6CCF69` |
| GlobalSign Root E46 | GlobalSign nv-sa | P-384 | 2046-03-20 00:00:00 UTC | `CBB9C44D84B8043E1050EA31A69F514955D7BFD2E2C6B49301019AD61D9F5058` |
| GlobalSign Root R46 | GlobalSign nv-sa | RSA-4096 | 2046-03-20 00:00:00 UTC | `4FA3126D8D3A11D1C4855A4F807CBAD6CF919D3A5A88B03BEA2C6372D93C40C9` |
| ISRG Root X1 | Internet Security Research Group (Let's Encrypt) | RSA-4096 | 2035-06-04 11:04:38 UTC | `96BCEC06264976F37460779ACF28C5A7CFE8A3C0AAE11A8FFCEE05C0BDDF08C6` |
| ISRG Root X2 | Internet Security Research Group (Let's Encrypt) | P-384 | 2040-09-17 16:00:00 UTC | `69729B8E15A86EFC177A57AFB7171DFC64ADD28C2FCA8CF1507E34453CCB1470` |
| Microsoft ECC Root Certificate Authority 2017 | Microsoft Corporation | P-384 | 2042-07-18 23:16:04 UTC | `358DF39D764AF9E1B766E9C972DF352EE15CFAC227AF6AD1D70E8E4A6EDCBA02` |
| Microsoft RSA Root Certificate Authority 2017 | Microsoft Corporation | RSA-4096 | 2042-07-18 23:00:23 UTC | `C741F70F4B2A8D88BF2E71C14122EF53EF10EBA0CFA5E64CFA20F418853073E0` |
| SSL.com TLS ECC Root CA 2022 | SSL Corporation | P-384 | 2046-08-19 16:33:47 UTC | `C32FFD9F46F936D16C3673990959434B9AD60AAFBB9E7CF33654F144CC1BA143` |
| SSL.com TLS RSA Root CA 2022 | SSL Corporation | RSA-4096 | 2046-08-19 16:34:21 UTC | `8FAF7D2E2CB4709BB8E0B33666BF75A5DD45B5DE480F8EA8D4BFE6BEBC17F2ED` |
| Sectigo Public Server Authentication Root E46 | Sectigo Limited | P-384 | 2046-03-21 23:59:59 UTC | `C90F26F0FB1B4018B22227519B5CA2B53E2CA5B3BE5CF18EFE1BEF47380C5383` |
| Sectigo Public Server Authentication Root R46 | Sectigo Limited | RSA-4096 | 2046-03-21 23:59:59 UTC | `7BB647A62AEEAC88BF257AA522D01FFEA395E0AB45C73F93F65654EC38F25A06` |
| USERTrust ECC Certification Authority | The USERTRUST Network | P-384 | 2038-01-18 23:59:59 UTC | `4FF460D54B9C86DABFBCFC5712E0400D2BED3FBC4D4FBDAA86E06ADCD2A9AD7A` |
| USERTrust RSA Certification Authority | The USERTRUST Network | RSA-4096 | 2038-01-18 23:59:59 UTC | `E793C9B02FD8AA13E21C31228ACCB08119643B749C898964B1746D46C3D4CBD2` |

Only the subject DN and public key of each are compiled in. pqpipe does
not check an anchor's own dates or extensions.

## Why these 22

The embedded set covers the vast majority of public HTTPS endpoints out
of the box (including api.anthropic.com, github.com, example.com,
Google, Cloudflare, AWS, Microsoft, DigiCert, Sectigo, Let's Encrypt,
GlobalSign and SSL.com) while staying compact enough to keep the
binary well under 128 KiB. None of the embedded roots use P-256 keys.

Sites under other public roots can use `-S` (to also load the system CA
bundle) or `-c`; private CAs use `-c`. See
[Trust a private CA](../how-to/trust-a-private-ca.md).

To check the fingerprint of an anchor file:

```
$ openssl x509 -in anchors/GTS_Root_R4.pem -outform DER | shasum -a 256
349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d  -
```

To change the list, see
[Maintain the trust anchors](../how-to/maintain-trust-anchors.md).
