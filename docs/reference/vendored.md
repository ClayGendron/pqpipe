# Vendored components

pqpipe bundles two libraries in `vendor/`. Both are unmodified copies of
release files; only files pqpipe does not use were left out. Each
directory has a `VENDORED.txt` with the details and a command that
compares the copy with the release tarball.

| | BearSSL | mlkem-native |
|---|---|---|
| Version | 0.6 | v2.1.0 |
| Directory | `vendor/bearssl/` | `vendor/mlkem-native/` |
| Source | https://bearssl.org/bearssl-0.6.tar.gz | https://github.com/pq-code-package/mlkem-native/archive/refs/tags/v2.1.0.tar.gz |
| Tarball SHA-256 | `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14` (as downloaded 2026-12-13; upstream signs rather than publishes a hash) | `ae8d178cc14c15721644898cbe36234a434568306e8d5e3000e36b538f41d598` |
| License | MIT, Copyright (c) 2016 Thomas Pornin (`LICENSE.txt`) | Apache-2.0 OR ISC OR MIT (`LICENSE`); pqpipe uses the MIT option |
| Files kept | 60: `LICENSE.txt`, `README.txt`, all 13 headers in `inc/`, `src/inner.h`, `src/config.h`, 43 sources | `LICENSE`, `META.yml`, `mlkem/mlkem_native.{c,h}`, `mlkem/mlkem_native_config.h`, the portable C in `mlkem/src/` (no `native/` backends, no assembly), and four test files |
| Local changes | none | none |
| Used for | ChaCha20 (`ct`), Poly1305 (`ctmul`), AES-CTR (`aes_ct`), GHASH (`ctmul32`), GCM, SHA-256, SHA-384, HMAC, X25519 (`c25519_i31`), P-256/P-384 (`prime_i31`), ECDSA verify, RSA PKCS#1 v1.5 and public exponentiation (RSA-PSS) | ML-KEM-768 deterministic key generation and decapsulation |
| Configuration | none; headers included with `-isystem` | `src/mlkem768.h`: parameter set 768, namespace `pqpipe_mlkem768`, no randomized API, no encapsulation, internal functions `static` |
| Checked by `make test` | indirectly, by every handshake test | `tests/kat.c` (upstream vectors through pqpipe's configuration) and upstream's `gen_KAT` (100 vectors; output SHA-256 must equal `kat-sha256` in `META.yml`: `8cff4255…c844`) |

## Licenses in practice

- The source tree carries all three license files (`LICENSE`,
  `vendor/bearssl/LICENSE.txt`, `vendor/mlkem-native/LICENSE`).
- `pqpipe` and `libpqpipe.a` contain code from both libraries, so
  `make install` also installs the three files to
  `PREFIX/share/doc/pqpipe/`. If you redistribute a binary, include them.
- mlkem-native has no `NOTICE` file, so the Apache-2.0 NOTICE rule does
  not apply; pqpipe uses mlkem-native under its MIT option anyway.
- The four test files from mlkem-native (`test/src/gen_KAT.c`,
  `test_common.h`, `test_namespace.h`,
  `test/test_vectors/expected_test_vectors.h`) carry the same triple
  license. They are used only by `make test`.

## Updating

See [Maintain mlkem-native](../how-to/maintain-mlkem-native.md) and
[Maintain BearSSL](../how-to/maintain-bearssl.md).
