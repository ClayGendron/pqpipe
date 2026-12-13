#!/bin/sh
# run.sh SECONDS : run each fuzz target for SECONDS (make fuzz-run).
#
# 1. Smoke run: every target for 1 s. This catches a sanitizer runtime
#    that hangs at startup, or a seed that crashes, within a minute.
# 2. Timed run: every target for SECONDS.
#
# Every run has a wall-clock watchdog (its time plus HANG_MARGIN seconds,
# default 60). A run still going then is reported as HUNG, with the end
# of its log and a sample of its stacks (sample on macOS, else gdb or
# lldb), and killed. A hang, a crash, a sanitizer report or a slow input
# (the driver's -timeout, 25 s) fails make fuzz-run. Inputs that crash or
# time out are saved as build/fuzz/artifacts/<target>-crash-* or
# -timeout-*; they keep failing the run until you delete them.

cd "$(dirname "$0")/.." || exit 1
S=${1:-60}
MARGIN=${HANG_MARGIN:-60}
F=build/fuzz
A=$F/artifacts
mkdir -p $A

# No leak checking (unsupported on macOS arm64; the targets keep a global
# trust store). abort_on_error=0: exit at once instead of abort(), which on
# macOS can spend a long time writing a crash report.
: "${ASAN_OPTIONS=detect_leaks=0:abort_on_error=0}"
: "${UBSAN_OPTIONS=print_stacktrace=1:abort_on_error=0}"
export ASAN_OPTIONS UBSAN_OPTIONS

TARGETS="fuzz_pq:corpus_tls fuzz_pq_real:corpus_tls fuzz_x509b:corpus_x509"
fail=0

# Stacks of a running process into FILE.
stacks() { # PID FILE
    if command -v sample >/dev/null 2>&1; then
        sample "$1" 3 -file "$2" >/dev/null 2>&1
    elif command -v gdb >/dev/null 2>&1; then
        gdb -p "$1" -batch -ex 'thread apply all bt' >"$2" 2>&1
    elif command -v lldb >/dev/null 2>&1; then
        lldb -p "$1" --batch -o 'thread backtrace all' >"$2" 2>&1
    else
        echo "(no sample, gdb or lldb to show the stacks)" >"$2"
    fi
}

# Run a command with its output in LOG and a wall-clock LIMIT. Prints a
# progress line every 30 s. Returns its exit status, or 124 if it hung
# (then LOG.stacks holds its stacks).
watched() { # NAME LIMIT LOG command...
    name=$1; limit=$2; log=$3; shift 3
    rm -f "$log.hung" "$log.stacks"
    "$@" >"$log" 2>&1 &
    pid=$!
    (
        i=0
        while kill -0 $pid 2>/dev/null; do
            if [ $i -ge $limit ]; then
                : > "$log.hung"
                stacks $pid "$log.stacks"
                kill -ALRM $pid 2>/dev/null    # the driver saves its input
                sleep 2
                kill -KILL $pid 2>/dev/null
                exit 0
            fi
            sleep 1
            i=$((i + 1))
            if [ $((i % 30)) -eq 0 ]; then
                echo "   ... $name: $i s: $(tail -1 "$log" | cut -c1-70)"
            fi
        done
    ) &
    wd=$!
    wait $pid 2>/dev/null
    st=$?
    wait $wd
    [ -f "$log.hung" ] && return 124
    return $st
}

run_target() { # BIN CORPUS SECONDS TAG
    bin=$1; corpus=fuzz/$2; secs=$3; tag=$4
    log=$F/$bin.$tag.log
    limit=$((secs + MARGIN))
    t0=$(date +%s)
    watched $bin $limit $log $F/$bin -max_total_time=$secs -max_len=20000 \
        -artifact_prefix=$A/$bin- $corpus
    st=$?
    el=$(($(date +%s) - t0))
    if [ $st -eq 124 ]; then
        echo "   HUNG: $bin still running after $limit s (limit: $secs s + $MARGIN s); killed"
        if [ -s $log ]; then
            echo "   last lines of $log:"
            tail -15 $log | sed 's/^/   | /'
        else
            echo "   $log is empty: the target hung before main() (sanitizer runtime?)"
        fi
        echo "   stacks (all of them in $log.stacks):"
        if grep -q 'Call graph:' $log.stacks 2>/dev/null; then
            sed -n '/Call graph:/,/Total number in stack/p' $log.stacks | head -40
        else
            head -40 $log.stacks
        fi | cut -c1-150 | sed 's/^/   | /'
        fail=1
    elif [ $st -ne 0 ] || ls $A/$bin-* >/dev/null 2>&1; then
        echo "   FINDING: $bin exit $st after $el s; artifacts: $(ls $A/$bin-* 2>/dev/null | tr '\n' ' ')"
        tail -40 $log | sed 's/^/   | /'
        fail=1
    else
        echo "   ok ($el s) $(grep '==FUZZ== done' $log | sed 's/==FUZZ== done: //')"
    fi
}

echo "fuzz: ASAN_OPTIONS=$ASAN_OPTIONS UBSAN_OPTIONS=$UBSAN_OPTIONS"
echo "== smoke run: 1 s per target"
for t in $TARGETS; do
    echo "== ${t%%:*} (smoke, seeds: fuzz/${t#*:})"
    run_target ${t%%:*} ${t#*:} 1 smoke
done
if [ $fail -ne 0 ]; then
    echo "fuzz: smoke run failed; timed runs not started"
    exit 1
fi
echo "== timed run: $S s per target"
for t in $TARGETS; do
    echo "== ${t%%:*} ($S s, seeds: fuzz/${t#*:})"
    run_target ${t%%:*} ${t#*:} $S run
done
if [ $fail -eq 0 ]; then
    echo "fuzz: no findings"
else
    echo "fuzz: FAILED (see above)"
fi
exit $fail
