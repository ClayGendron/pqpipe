#!/bin/sh
# run.sh SECONDS : run each fuzz target for SECONDS (make fuzz-run).
# Crashes, sanitizer reports and hangs are saved as
# build/fuzz/artifacts/<target>-crash-* / -timeout-*; any of them fails.
cd "$(dirname "$0")/.." || exit 1
S=${1:-60}
F=build/fuzz
mkdir -p $F/artifacts
fail=0
for t in fuzz_pq:corpus_tls fuzz_pq_real:corpus_tls fuzz_x509b:corpus_x509; do
    bin=${t%%:*}; corpus=fuzz/${t#*:}
    echo "== $bin ($S s, seeds: $corpus)"
    ASAN_OPTIONS=detect_leaks=0 $F/$bin -max_total_time=$S -max_len=20000 \
        -artifact_prefix=$F/artifacts/$bin- $corpus > $F/$bin.log 2>&1
    st=$?
    tail -1 $F/$bin.log
    if [ $st -ne 0 ] || ls $F/artifacts/$bin-* >/dev/null 2>&1; then
        echo "   FINDING: exit $st, see $F/$bin.log and $F/artifacts/"
        fail=1
    fi
done
[ $fail -eq 0 ] && echo "fuzz: no findings"
exit $fail
