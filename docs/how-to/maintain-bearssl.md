# Add or update BearSSL code

*For maintainers.* pqpipe uses 38 source files of BearSSL 0.6,
unmodified, in `vendor/bearssl/`. BearSSL has had no release since 0.6
(2018); upstream development continues in its git repository.

## Add a primitive

When new code needs a BearSSL function that is not yet vendored:

1. Find the source file that defines it in the same `bearssl-0.6`
   tarball (SHA-256 in `vendor/bearssl/VENDORED.txt`).
2. Copy it, unmodified, to the same path under `vendor/bearssl/src/`.
   The Makefile compiles every `vendor/bearssl/src/*/*.c`.
3. Build. If the linker reports undefined `br_*` symbols, copy the files
   that define them too, and repeat.
4. Add the files to the list in `VENDORED.txt` and update the count
   ("the 38 sources") there, in `README.md` and in
   `docs/reference/vendored.md` and `docs/reference/build.md`.
5. Run `make test` and `make size`.

Prefer the `i31` and `ct` implementations already in use: they are
constant-time and portable to 32-bit PowerPC.

## Remove a primitive

`pqpipe` links every vendored object directly, so the linker cannot
tell you which are unused. To check a file, delete it and run `make
clean && make test`. If both the command and `build/test/libcheck`
link and the tests pass, the file was unused: update the same lists as
above.

## Move to a newer BearSSL

There is no newer release. Taking code from BearSSL's git repository
means vendoring a commit instead of a tarball: record the commit hash
instead of the tarball's SHA-256 in `VENDORED.txt`, replace every
vendored file from that commit, and run the full tests (`make test`,
`make test-net`, `make fuzz-run FUZZ_TIME=300`).
