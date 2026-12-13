# Build for another architecture or an older macOS

`ARCHFLAGS` is added to every compile and link, so the size-reducing
flag probes see the target too.

## Intel Mac, from an Apple silicon Mac

```
$ make clean
$ make ARCHFLAGS="-arch x86_64 -mmacosx-version-min=10.13"
$ file pqpipe
pqpipe: Mach-O 64-bit executable x86_64
$ make size
pqpipe: 66560 bytes (limit 131072)
```

`make test` runs the binary, so on Apple silicon it needs Rosetta.

## Older macOS versions

Current Xcode supports deployment targets back to macOS 10.13. For
older systems (Mac OS X 10.0 to 10.12, PowerPC or 32-bit Intel), build
on that system, or on a Mac with an Xcode or GCC of that era, with the
same `make`, setting `CC` and `ARCHFLAGS` for that compiler (for
example `-arch ppc` with Apple's GCC 4.0).

None of these builds has been tried yet; see
[platforms](../reference/platforms.md). Please report the result.

## A universal binary

Build each architecture in its own copy of the tree, then join them:

```
$ lipo -create -output pqpipe x86_64/pqpipe arm64/pqpipe
$ lipo -info pqpipe
Architectures in the fat file: pqpipe are: x86_64 arm64 
```

## Another compiler

```
$ make clean
$ make CC=gcc-16
$ make size
pqpipe: 95016 bytes (limit 131072)
```

GCC has no `-Oz`, so it uses `-Os` and produces a larger binary.
