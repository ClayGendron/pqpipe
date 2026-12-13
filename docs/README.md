# pqpipe documentation

The documentation is split into four kinds, following
[Diátaxis](https://diataxis.fr/). Each answers a different need; pick
the one that matches yours.

| If you want to... | Read |
|---|---|
| learn pqpipe by using it, step by step | **Tutorials** |
| get a specific task done | **How-to guides** |
| look up an exact fact: an option, a function, a rule | **Reference** |
| understand why pqpipe works the way it does | **Explanation** |

## Tutorials

Start here if you are new to pqpipe.

1. [Your first post-quantum connection](tutorials/first-connection.md):
   build pqpipe, connect, and read its report.
2. [Use pqpipe from your program](tutorials/from-your-program.md): run
   pqpipe from a script and from C, the way CodeOSX does.

## How-to guides

Using pqpipe:

- [Install and uninstall](how-to/install.md)
- [Check that a connection is post-quantum](how-to/check-post-quantum.md)
- [Trust a private CA or a corporate proxy](how-to/trust-a-private-ca.md)
- [Connect by IP address or to a different name](how-to/connect-by-ip.md)
- [Use pqpipe with CodeOSX](how-to/use-with-codeosx.md)
- [Link libpqpipe.a into a C program](how-to/link-the-library.md)
- [Build for another architecture or an older macOS](how-to/cross-build.md)
- [Troubleshoot a failed connection](how-to/troubleshoot.md): every
  error message
- [Report a security problem](../SECURITY.md)

Maintaining pqpipe:

- [Contribute a change](../CONTRIBUTING.md)
- [Review pqpipe's security](how-to/review-security.md): the checklist
  for reviewers
- [Update mlkem-native](how-to/maintain-mlkem-native.md)
- [Add or update BearSSL code](how-to/maintain-bearssl.md)
- [Change the embedded trust anchors](how-to/maintain-trust-anchors.md)
- [Keep CI and fuzzing working](how-to/maintain-ci-and-fuzzing.md)
- [Make a release](how-to/maintain-release.md)

## Reference

- [Command line](reference/cli.md): options, output, exit status, every
  message
- [Library](reference/library.md): every function, type and constant
  of `pqpipe.h`
- [CodeOSX interface](reference/codeosx-interface.md): the stable
  contract with CodeOSX
- [Protocol profile](reference/protocol.md): what pqpipe sends,
  accepts and refuses in TLS 1.3
- [Certificate validation rules](reference/certificates.md)
- [Embedded trust anchors](reference/trust-anchors.md)
- [Build system](reference/build.md): make targets, variables, installed
  files
- [Supported platforms](reference/platforms.md): what has and has not
  been tested
- [Sizes and memory](reference/sizes.md)
- [Vendored components](reference/vendored.md): BearSSL, mlkem-native,
  licenses
- [Tests and fuzzing](reference/tests.md)

## Explanation

- [What pqpipe protects against](explanation/threat-model.md)
- [Why pqpipe is built this way](explanation/design.md)
- [Closing a connection](explanation/closing.md)
- [The December 2026 changes](explanation/december-2026.md): the NSA,
  Chrome and Mozilla announcements, and where pqpipe stands

## Keeping the docs right

`make test` runs `tests/docs.sh`, which checks that the usage text in
the CLI reference is what `pqpipe -h` prints, that every constant and
function of `pqpipe.h`, every make target and every error message is
documented, and that every relative link works. Commands and outputs in
these pages were run on macOS 26.5 on 13 December 2026; addresses,
dates and headers in server replies will differ when you run them.
