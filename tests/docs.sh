#!/bin/sh
# docs.sh PQPIPE : check that the documentation matches the code.
#   - the usage text in docs/reference/cli.md is what `pqpipe -h` prints;
#   - every macro and function of src/pqpipe.h is in docs/reference/library.md;
#   - every make target is in docs/reference/build.md;
#   - every error message of src/main.c and pqpipe_strerror is in
#     docs/reference/cli.md and docs/how-to/troubleshoot.md;
#   - every relative link in the Markdown files points to a file.
# Prints one line per problem; exits 1 if there is any.

cd "$(dirname "$0")/.." || exit 1
BIN=${1:-./pqpipe}
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pqpipe-docs.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT
bad=0
n=0
miss() { echo "  docs: $*"; bad=1; }

# usage text
sed -n '/<!-- usage -->/,/<!-- \/usage -->/p' docs/reference/cli.md \
    | sed '1,2d;$d' | sed '$d' > "$TMP/doc_usage"
"$BIN" -h > "$TMP/usage" 2>&1
cmp -s "$TMP/doc_usage" "$TMP/usage" || miss "usage text in docs/reference/cli.md differs from pqpipe -h"
n=$((n + 1))

# pqpipe.h macros and functions
for m in $(grep -o '^#define PQPIPE_[A-Z0-9_]*' src/pqpipe.h | sed 's/#define //' | grep -v '^PQPIPE_H$'); do
    n=$((n + 1))
    grep -q "\`$m\`" docs/reference/library.md || miss "$m not in docs/reference/library.md"
done
for f in $(grep -o 'pqpipe_[a-z_]*(' src/pqpipe.h | tr -d '(' | sort -u); do
    n=$((n + 1))
    grep -q "^### \`$f\`" docs/reference/library.md || miss "$f() has no section in docs/reference/library.md"
done

# the version, wherever the docs show it
v=$(sed -n 's/^#define PQPIPE_VERSION "\(.*\)"$/\1/p' src/pqpipe.h)
for f in docs/reference/library.md docs/reference/cli.md docs/how-to/install.md; do
    n=$((n + 1))
    grep -q -F "$v" $f || miss "$f does not show version $v"
done

# make targets
for t in $(sed -n 's/^\.PHONY://p' Makefile); do
    [ "$t" = FORCE ] && continue
    n=$((n + 1))
    grep -q "^| \`$t\`" docs/reference/build.md || miss "make $t not in docs/reference/build.md"
done

# error messages
{
    sed -n '/^const char \*pqpipe_strerror/,/^}/p' src/tls.c | grep -o 'return "[^"]*"' \
        | sed 's/^return "//; s/"$//' \
        | grep -v -e '^success$' -e '^unknown error$' -e '^no data available yet$' \
                  -e '^fatal alert from the server$'
    grep -o 'die([0-9], "[^"]*"' src/main.c | sed 's/^die([0-9], "//; s/"$//; s/ *$//'
    grep -o 'snprintf(err, err_size, "[^"%]*' src/anchors.c | sed 's/^.*"//; s/ *$//'
    echo "server sent fatal alert"
} | sort -u > "$TMP/msgs"
while IFS= read -r m; do
    for d in docs/reference/cli.md docs/how-to/troubleshoot.md; do
        n=$((n + 1))
        grep -q -F -- "$m" $d || miss "message \"$m\" not in $d"
    done
done < "$TMP/msgs"

# relative links
for f in README.md CONTRIBUTING.md SECURITY.md CHANGELOG.md $(find docs -name '*.md'); do
    [ -f "$f" ] || continue
    dir=$(dirname "$f")
    for l in $(grep -o '\]([^)]*)' "$f" | sed 's/^](//; s/)$//; s/#.*//' | grep -v -e '^http' -e '^mailto:' -e '^$'); do
        n=$((n + 1))
        [ -e "$dir/$l" ] || miss "$f: broken link $l"
    done
done

if [ $bad -eq 0 ]; then
    echo "docs: $n checks ok (usage, API, targets, messages, links)"
fi
exit $bad
