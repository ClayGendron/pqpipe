# Tests and fuzzing reference

## `make test` (offline)

`tests/run.sh`, about 35 seconds. 62 checks on 2026-12-13 (macOS 26.5,
OpenSSL 4.1.0, Python 3.10). Parts:

| Part | What it checks |
|---|---|
| ML-KEM-768 | `tests/kat.c`: upstream's test vector through pqpipe's own build of mlkem-native (key generation, decapsulation, implicit rejection on 12 tampered ciphertexts). Upstream's unmodified `gen_KAT` (100 vectors): output SHA-256 must equal `kat-sha256` in `vendor/mlkem-native/META.yml`. |
| Unit | `tests/unit.c`: trust store (22 embedded roots + system CA bundle), PEM/base64 strictness, anchor names, error/alert/group/cipher/signature names, error texts free of ` TLS 1.`, state checks before the handshake, NULL safety, key wiping, half-close writes, non-blocking read, close_notify alert level, post-handshake interleaving and control-record flood limits, sequence saturation, legacy_version check, strict ECDSA DER & RSA-PSS rejection, AES-GCM/ChaCha20 record round-trip and MAC verification, HRR validation, strict group flags, WOULDBLOCK during the handshake. |
| Library from outside | `tests/libcheck.c` built with `-std=c89 -pedantic -Werror`, `pqpipe.h` and `libpqpipe.a` only. |
| Examples | `examples/fetch.c` and `examples/spawn.c` build with `-pedantic -Werror`. |
| Docs | `tests/docs.sh`: usage text, constants, functions, targets and error messages are documented; relative links resolve. |
| Anchors | `src/anchors_data.h` regenerates byte for byte from `anchors/*.pem`. |
| Command line | exit status and message for bad arguments, ports (including overflow), timeouts (`-t`), control/space characters in host and `-n`, IP literals, server names, CA files, refused connection, `-V`, `-h`. |
| Local OpenSSL server | `X25519MLKEM768`; `secp384r1`, `x25519` and `secp256r1` via HelloRetryRequest; stateless cookie-only HRR; server preferring `secp384r1` but offering the hybrid; `TLS_AES_256_GCM_SHA384` and `TLS_AES_128_GCM_SHA256`; RSA leaf certificate (RSA-PSS); refusal of TLS 1.2-only and P-521-only servers; `-P` strict refusal of P-256 and X25519; `examples/spawn.c`; wrong name; embedded roots only; `PQPIPE_CA_FILE`; half-close; interactive relay; 3 MB download; 2 MB upload; KeyUpdate both ways; fault hooks (transcript corruption before Finished and CertificateVerify, verify-name override). |
| Record-level MITM | `tests/mitm.py`, 18 runs: pass-through (both groups), tampered ClientHello and ServerHello random, ServerHello version, TLS 1.2 downgrade, forged HelloRetryRequest (two cases), HelloRetryRequest to P-521 (default) and P-256/X25519 (strict `-P`), truncated handshake, tampered, dropped, duplicated and cut encrypted records, tampered and truncated application data. |
| X.509 matrix | `tests/pki_matrix.sh`, 38 cases against `tests/snisrv.py` (Python `ssl`): wildcards, RSA leaf (RSA-PSS), missing cA, keyUsage, pathLen, leaf and intermediate EKU, critical and non-critical unknown extensions, expired and future certificates and intermediates, GeneralizedTime, missing SAN, RSA intermediates and chains, 1024-bit RSA rejection, v1 intermediate, critical and non-critical nameConstraints, bad signature, wrong order, missing intermediate, wrong root, exact-DER direct trust and forged-SAN pin rejection. |

The test PKI is generated at run time by `tests/mkpki.sh` into a
temporary directory and deleted afterwards. No key or generated
certificate is in the repository.

Requirements and skips: see [build reference](build.md#test-tools).

## `make test-net` (online)

`tests/net.sh`, about 5 seconds, 10 checks:

| Check | Expect |
|---|---|
| api.anthropic.com | X25519MLKEM768 and an HTTP response |
| example.com | HTTP 200 |
| github.com | HTTP response (general-purpose HTTPS compatibility) |
| valid.x2.test-certs.letsencrypt.org | accepted, anchor "ISRG Root X2" |
| expired.x2.test-certs.letsencrypt.org | "expired" |
| valid.ye.test-certs.letsencrypt.org | "not trusted" (ISRG Root YE is not embedded) |
| api.anthropic.com checked against another name | `PQPIPE_E_X509_NAME` (-20) |
| api.anthropic.com with SNI wrong-sni.invalid | refused |
| `examples/fetch.c` api.anthropic.com | X25519MLKEM768 and an HTTP response |
| `examples/spawn.c` example.com | the ` TLS 1.3, ` line and HTTP 200 |

## Fuzzing

`make fuzz` builds three targets with ASan, UBSan and
`-fsanitize-coverage=trace-pc`, linked with `fuzz/driver.c`, a small
coverage-guided driver that takes libFuzzer's flags (no libFuzzer
needed).

| Target | Input | Notes |
|---|---|---|
| `fuzz_pq` | server byte stream into `pqpipe_handshake` and `pqpipe_read` | built with `PQPIPE_FUZZ`: null cipher, fixed randomness, signature, Finished, key exchange and certificate failures ignored, so every parser is reached |
| `fuzz_pq_real` | same | release code paths, real crypto |
| `fuzz_x509b` | concatenated DER certificates into the chain verifier, anchor parser, `pqpipe_trust_add_der` and CN extraction | |

`data[0]` of each input selects read chunk size, host name and read
size. Seeds: `fuzz/corpus_tls/` (recorded server flights from
api.anthropic.com and from the test PKI, with and without
HelloRetryRequest) and `fuzz/corpus_x509/` (one chain per X.509 matrix
case). `FUZZ_CAFILE=path` adds a PEM file to the targets' trust store.

`make fuzz-run FUZZ_TIME=N` runs `fuzz/run.sh`: a 1-second smoke run of
each target, then N seconds each, each under a watchdog of its time plus
`HANG_MARGIN` (60) seconds.

| Outcome | Reported as | Fails the run |
|---|---|---|
| clean | `ok (N s) ... execs ... cov ...` | no |
| sanitizer report, crash, abort | `FINDING`, log tail, input saved as `build/fuzz/artifacts/TARGET-crash-HASH` | yes |
| one input over 25 s | `FINDING`, `TARGET-timeout-HASH` | yes |
| whole run over its limit | `HUNG`, log tail, stack sample (`sample`, `gdb` or `lldb`) | yes |
| an artifact left from an earlier run | `FINDING` | yes, until deleted |

Re-run a saved input with `build/fuzz/TARGET build/fuzz/artifacts/FILE`.
Driver flags: `-runs=N -max_total_time=S -max_len=N -seed=N -timeout=S
-dict=FILE -artifact_prefix=PATH`.
