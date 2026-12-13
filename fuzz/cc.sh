#!/bin/sh
# cc.sh [COMPILER...] : print the first compiler whose AddressSanitizer and
# UndefinedBehaviorSanitizer runtime works: it builds a small program with
# the fuzz flags, and the program starts and exits within PROBE_TIME
# seconds (default 20). make fuzz uses this when FUZZ_CC is not set.
#
# Candidates, in order: Homebrew GCC (newest first), the arguments, cc.
# Rejected candidates are listed on stderr. Exit status 1 if none works.
#
# Why a probe: some sanitizer runtimes deadlock before main() on macOS 26.
# GCC 15's libasan and Apple clang 17's both hang in
# __sanitizer::get_dyld_hdr() -> dyld_shared_cache_iterate_text() ->
# malloc() -> AsanInitFromRtl(). A fuzz target built with one of them
# prints nothing and never exits. GCC 16 starts normally.

LIMIT=${PROBE_TIME:-20}
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined -g -O1"
DIR=$(mktemp -d "${TMPDIR:-/tmp}/pqpipe-cc.XXXXXX") || exit 1
trap 'rm -rf "$DIR"' EXIT

# The coverage callback is in its own file, built without coverage (as in
# fuzz/driver.c): instrumenting it would make it call itself.
printf '%s\n' \
    'void __sanitizer_cov_trace_pc(void);' \
    'void __sanitizer_cov_trace_pc(void) {}' > "$DIR/cov.c"
printf '%s\n' \
    '#include <stdlib.h>' \
    '#include <string.h>' \
    'int main(int argc, char **argv)' \
    '{' \
    '    char *p = malloc(16);' \
    '    (void)argv;' \
    '    if (p == NULL) return 1;' \
    '    memset(p, argc, 16);' \
    '    free(p);' \
    '    return 0;' \
    '}' > "$DIR/probe.c"

# Run a command with a wall-clock limit; its status, or 124 if it hung.
run_limited() {
    "$@" >"$DIR/out" 2>&1 &
    pid=$!
    (
        i=0
        while kill -0 $pid 2>/dev/null; do
            if [ $i -ge $LIMIT ]; then
                : > "$DIR/hung"
                kill -KILL $pid 2>/dev/null
                exit 0
            fi
            sleep 1
            i=$((i + 1))
        done
    ) &
    wd=$!
    wait $pid 2>/dev/null
    st=$?
    wait $wd
    if [ -f "$DIR/hung" ]; then
        rm -f "$DIR/hung"
        return 124
    fi
    return $st
}

for cc in $(ls /opt/homebrew/bin/gcc-[0-9]* /usr/local/bin/gcc-[0-9]* 2>/dev/null \
            | sort -t- -k2 -n -r) "$@" cc; do
    command -v "$cc" >/dev/null 2>&1 || continue
    rm -f "$DIR/probe" "$DIR/cov.o"
    if ! { "$cc" $SAN -c -o "$DIR/cov.o" "$DIR/cov.c" \
           && "$cc" $SAN -fsanitize-coverage=trace-pc -o "$DIR/probe" \
                "$DIR/probe.c" "$DIR/cov.o"; } >"$DIR/out" 2>&1; then
        echo "fuzz/cc.sh: $cc: cannot build with ASan + UBSan ($(head -1 "$DIR/out"))" >&2
        continue
    fi
    run_limited "$DIR/probe"
    st=$?
    if [ $st -eq 0 ]; then
        echo "$cc"
        exit 0
    fi
    if [ $st -eq 124 ]; then
        echo "fuzz/cc.sh: $cc: sanitizer runtime hung at startup (killed after $LIMIT s)" >&2
    else
        echo "fuzz/cc.sh: $cc: test program failed, exit $st ($(head -1 "$DIR/out"))" >&2
    fi
done
echo "fuzz/cc.sh: no compiler with a working ASan + UBSan runtime" \
     "(on macOS 26: brew install gcc, for GCC 16 or later)" >&2
exit 1
