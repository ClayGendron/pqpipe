# Update mlkem-native

*For maintainers.* mlkem-native provides ML-KEM-768. It is vendored
unmodified in `vendor/mlkem-native/`; details in
[vendored components](../reference/vendored.md).

## 1. Get the release and check it

Download the release tarball from
https://github.com/pq-code-package/mlkem-native/releases into an empty
directory outside the tree, and record its SHA-256:

```
$ shasum -a 256 vX.Y.Z.tar.gz
$ tar xzf vX.Y.Z.tar.gz
```

Read the release notes for changes to the configuration options used in
`src/mlkem768.h` (`MLK_CONFIG_PARAMETER_SET`,
`MLK_CONFIG_NAMESPACE_PREFIX`, `MLK_CONFIG_NO_RANDOMIZED_API`,
`MLK_CONFIG_NO_ENCAPS_API`) and to the function names called in
`src/tls.c` (`pqpipe_mlkem768_keypair_derand`, `pqpipe_mlkem768_dec`).

## 2. Replace the files

Copy the same set of files as before (listed in
`vendor/mlkem-native/VENDORED.txt`), at the same paths:

- `LICENSE`, `META.yml`;
- `mlkem/mlkem_native.c`, `mlkem/mlkem_native.h`,
  `mlkem/mlkem_native_config.h`;
- `mlkem/src/`, then delete `mlkem/src/native/` and
  `mlkem/src/fips202/native/` (no assembly);
- `test/src/gen_KAT.c`, `test/src/test_common.h`,
  `test/src/test_namespace.h`, `test/test_vectors/expected_test_vectors.h`.

Remove files the new release no longer has. Do not edit any file.

## 3. Update the records

In `vendor/mlkem-native/VENDORED.txt`: version, URL, SHA-256, the
ML-KEM-768 `kat-sha256` from the new `META.yml`, and the file list if it
changed. Update the version in `src/mlkem768.h`, `README.md`,
`docs/reference/vendored.md` and `CHANGELOG.md`.

## 4. Test

```
$ make clean && make test && make test-net && make size
```

`make test` runs the upstream known-answer test through pqpipe's build
and upstream's `gen_KAT`, whose output must hash to `kat-sha256` in
`META.yml`. Both must pass. Then run the vendored-copy check in
`VENDORED.txt`; it must print nothing.

## 5. Commit

One commit: "Update mlkem-native to vX.Y.Z", with the tarball's SHA-256
in the message.
