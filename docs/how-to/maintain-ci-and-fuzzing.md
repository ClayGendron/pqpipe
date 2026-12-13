# Keep CI and fuzzing working

*For maintainers.* CI runs two GitHub Actions jobs in
`.github/workflows/ci.yml`: `macos-latest` (default build, `make warn`
with and without `IPV6=1`, `make test REQUIRE_ALL=1`, `make size`,
install/uninstall into a staging directory, and a 20 s/target fuzz run)
and `ubuntu-latest` (Linux ELF build, `make warn` with and without
`IPV6=1`, `make test`, `make size` default and `TINY=1`, `IPV6=1` build,
and a 20 s/target fuzz run).

## Run the fuzzers locally

```
$ make fuzz-run FUZZ_TIME=30
```

`fuzz/cc.sh` first picks a compiler whose AddressSanitizer runtime
works. On macOS 26 that means Homebrew GCC 16 or later:

```
$ brew install gcc
$ sh fuzz/cc.sh
/opt/homebrew/bin/gcc-16
```

Each target then runs under a watchdog, which prints a progress line
every 30 seconds. The end of a clean run looks like this (numbers vary):

```
== timed run: 30 s per target
== fuzz_pq (30 s, seeds: fuzz/corpus_tls)
   ... fuzz_pq: 30 s: #2176	cov: 3525 corp: 102 exec/s: 104
   ok (31 s) 3136 execs in 30.1 s (104 exec/s), cov 3547, corpus 108 (+96 new)
== fuzz_pq_real (30 s, seeds: fuzz/corpus_tls)
   ...
   ok (31 s) 14976 execs in 30.0 s (499 exec/s), cov 695, corpus 53 (+41 new)
== fuzz_x509b (30 s, seeds: fuzz/corpus_x509)
   ...
   ok (30 s) 88832 execs in 30.0 s (2958 exec/s), cov 2807, corpus 265 (+239 new)
fuzz: no findings
```

## When the fuzz step fails

The log says which of three things happened:

| Report | Meaning | What to do |
|---|---|---|
| `fuzz/cc.sh: no compiler with a working ASan + UBSan runtime` | Every candidate's sanitizer runtime crashed or hung at startup | Install a newer compiler (`brew install gcc`), or set `FUZZ_CC=` to one that works. Do not make the step optional. |
| `FINDING` | A crash, sanitizer report or slow input. The input is in `build/fuzz/artifacts/` | Reproduce with `build/fuzz/TARGET build/fuzz/artifacts/FILE`, fix the bug, and add the input to the target's corpus. |
| `HUNG` | The whole run went past its time plus `HANG_MARGIN` (60 s). The report shows the log tail and a stack sample | If the log is empty, the target hung before `main()`: a sanitizer runtime problem, see the first row. Otherwise the stacks show the loop. |

In CI the whole report is in the step's log; there is nothing to
download. Fuzz findings
that are security bugs follow [SECURITY.md](../../SECURITY.md); do not
paste the input into a public issue.

## Background: the macOS 26 sanitizer hang

On macOS 26, the AddressSanitizer runtimes of GCC 15 and Apple clang 17
deadlock before `main()`: ASan's start-up calls into dyld, which calls
`malloc`, which waits for ASan's own start-up. The process spins
forever without output. GCC 16's runtime works. This is why
`fuzz/cc.sh` tests each compiler with a small program, under a time
limit, before `make fuzz` uses it, and why every fuzz run has a
watchdog.

## When the runner image changes

`macos-latest` moves to new macOS and Xcode versions without notice.
The "Tools" step prints the macOS, compiler, OpenSSL and Python
versions; compare them with the last green run when something breaks.
`make test` needs an OpenSSL 3.5 or later with ML-KEM (CI installs
Homebrew's `openssl@3`).

Update action versions (`actions/checkout`) when GitHub deprecates the
Node.js version they run on.
