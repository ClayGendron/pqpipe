# Make a release

*For maintainers.* pqpipe has no release yet; the version is
`0.1.0-dev`. Versions follow [Semantic Versioning](https://semver.org/).
Before 1.0, a change to the [CodeOSX interface](../reference/codeosx-interface.md)
or to the library API bumps the minor version.

## 1. Check the tree

On an up-to-date `main`, with a clean working tree:

```
$ make clean
$ make
$ make warn
$ make test REQUIRE_ALL=1
$ make test-net
$ make size
$ make fuzz-run FUZZ_TIME=300
```

All must pass, and the latest CI run on `main` must be green. If you can,
also build on an older Mac or a PowerPC system and add the result to
[platforms](../reference/platforms.md).

## 2. Set the version

1. In `src/pqpipe.h`, set `PQPIPE_VERSION` (for example `"0.1.0"`).
2. Update the version where the docs show it. `make test` fails until
   they match (`tests/docs.sh`):

   ```
   $ grep -rn 0.1.0-dev docs README.md
   ```

3. In `CHANGELOG.md`, change `## 0.1.0-dev (unreleased)` to
   `## 0.1.0 (YYYY-MM-DD)`. Check that it lists every user-visible
   change, and marks breaking ones.
4. Re-measure the sizes and update
   [sizes](../reference/sizes.md) if they changed.
5. Run `make test` again, and commit: "Release 0.1.0".

## 3. Tag and publish

```
$ git tag -a v0.1.0 -m "pqpipe 0.1.0"
$ git push origin main v0.1.0
```

Create a GitHub release from the tag and paste the changelog section.
GitHub attaches the source archives. Then set `PQPIPE_VERSION` to the
next `-dev` version, add an empty `unreleased` section to
`CHANGELOG.md`, and commit.

## 4. Tell CodeOSX

If the release changes anything CodeOSX relies on, release the matching
CodeOSX change at the same time, and update the install instructions it
prints if they changed.
