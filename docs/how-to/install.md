# Install and uninstall pqpipe

You need a C compiler and `make`. On macOS, install the command line
tools with `xcode-select --install` if `cc` is missing. Nothing else is
needed: BearSSL and mlkem-native are in the source tree.

## Install from GitHub

```
$ git clone https://github.com/ClayGendron/pqpipe
$ cd pqpipe
$ make
$ sudo make install
```

This installs:

```
/usr/local/bin/pqpipe
/usr/local/lib/libpqpipe.a
/usr/local/include/pqpipe.h
/usr/local/share/doc/pqpipe/LICENSE
/usr/local/share/doc/pqpipe/LICENSE.BearSSL
/usr/local/share/doc/pqpipe/LICENSE.mlkem-native
```

Check it:

```
$ pqpipe -V
pqpipe 0.1.0-dev
```

## Install without sudo

Choose a prefix you can write to, and put its `bin` on your `PATH`:

```
$ make install PREFIX=$HOME/.local
$ export PATH=$HOME/.local/bin:$PATH
```

CodeOSX searches `PATH`, so it finds pqpipe there too.

## Install on a Mac that cannot use GitHub

A Mac too old to reach github.com over HTTPS cannot clone the
repository. Download the source on another computer:

```
https://github.com/ClayGendron/pqpipe/archive/refs/heads/main.tar.gz
```

Copy `pqpipe-main.tar.gz` to the old Mac (USB stick, local network),
then:

```
$ gunzip -c pqpipe-main.tar.gz | tar xf -
$ cd pqpipe-main
$ make
$ sudo make install
```

This path is not tested on Mac OS X before 10.13 yet; see
[platforms](../reference/platforms.md).

## Stage an install for a package

`DESTDIR` puts the files under a staging directory:

```
$ make install DESTDIR=/tmp/stage
```

## Uninstall

Use the same `PREFIX` (and `DESTDIR`) you installed with:

```
$ sudo make uninstall
rm -f /usr/local/bin/pqpipe /usr/local/lib/libpqpipe.a /usr/local/include/pqpipe.h
rm -f /usr/local/share/doc/pqpipe/LICENSE /usr/local/share/doc/pqpipe/LICENSE.BearSSL /usr/local/share/doc/pqpipe/LICENSE.mlkem-native
rmdir /usr/local/share/doc/pqpipe 2>/dev/null || true
```

`make uninstall` removes only the six files above and the empty
`share/doc/pqpipe` directory. It works from a fresh copy of the source
too; it does not need the build.
