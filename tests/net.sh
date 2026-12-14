#!/bin/sh
# net.sh - online tests (make test-net): real servers on the Internet.
#
#   api.anthropic.com        X25519MLKEM768 (0x11ec) and an HTTP response
#   example.com              the README example
#   *.test-certs.letsencrypt.org: valid (ISRG Root X2), expired, untrusted
#   wrong certificate name   rejected (tlsprobe verify-name hook)
#   wrong SNI                rejected
#   examples/fetch.c and examples/spawn.c against real servers

cd "$(dirname "$0")/.." || exit 1
BIN=./pqpipe
PROBE=build/test/tlsprobe
PASS=0
FAIL=0
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pqpipe-net.XXXXXX") || exit 1
trap 'rm -rf "$TMP"' EXIT

ok()  { PASS=$((PASS + 1)); echo "  ok    $*"; }
bad() { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }

get() { # host [args]: GET / with Connection: close
    h=$1; shift
    printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' "$h" \
        | $BIN "$@" "$h" >"$TMP/out" 2>"$TMP/err"
}

echo "pqpipe online tests"
get api.anthropic.com -v
st=$?
if [ $st -eq 0 ] && grep -q "group X25519MLKEM768 (0x11ec)" "$TMP/err" && grep -q "^HTTP/1.1 " "$TMP/out"; then
    ok "api.anthropic.com: $(head -1 "$TMP/out" | tr -d '\r'), $(grep -o 'group.*' "$TMP/err")"
else
    bad "api.anthropic.com: exit $st, $(tail -1 "$TMP/err")"
fi
get example.com -v
st=$?
if [ $st -eq 0 ] && grep -q "^HTTP/1.1 200" "$TMP/out"; then
    ok "example.com: $(head -1 "$TMP/out" | tr -d '\r'), $(grep -o 'group.*' "$TMP/err"), $(tail -1 "$TMP/err" | cut -c9-)"
else
    bad "example.com: exit $st, $(tail -1 "$TMP/err")"
fi
get github.com -v
st=$?
if [ $st -eq 0 ] && grep -q "^HTTP/1.1 " "$TMP/out"; then
    ok "github.com: $(head -1 "$TMP/out" | tr -d '\r'), $(grep -o 'TLS 1\.3, .*' "$TMP/err")"
else
    bad "github.com: exit $st, $(tail -1 "$TMP/err")"
fi

expect_fail() { # host pattern
    get "$1"
    st=$?
    if [ $st -eq 1 ] && grep -q "$2" "$TMP/err"; then
        ok "$1: rejected: $(cut -d: -f4- "$TMP/err" | cut -c2-)"
    else
        bad "$1: exit $st, $(tail -1 "$TMP/err")"
    fi
}
get valid.x2.test-certs.letsencrypt.org -v
st=$?
if [ $st -eq 0 ] && grep -q 'anchor "ISRG Root X2"' "$TMP/err"; then
    ok "valid.x2.test-certs.letsencrypt.org: accepted, $(grep -o 'anchor "[^"]*"' "$TMP/err")"
else
    bad "valid.x2.test-certs.letsencrypt.org: exit $st, $(tail -1 "$TMP/err")"
fi
expect_fail expired.x2.test-certs.letsencrypt.org "expired"
expect_fail valid.ye.test-certs.letsencrypt.org "not trusted"

r=$($PROBE api.anthropic.com 443 api.anthropic.com - 0 wrong.example.com 2>&1)
case "$r" in "HANDSHAKE_FAIL -20") ok "certificate name mismatch: $r";; *) bad "name mismatch: $r";; esac
printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | $BIN -n wrong-sni.invalid api.anthropic.com >/dev/null 2>"$TMP/err"
st=$?
if [ $st -ne 0 ]; then ok "wrong SNI (wrong-sni.invalid at api.anthropic.com): exit $st, $(cut -d: -f4- "$TMP/err" | cut -c2-)"
else bad "wrong SNI accepted"; fi

if build/test/fetch api.anthropic.com >"$TMP/out" 2>"$TMP/err" \
   && grep -q "X25519MLKEM768" "$TMP/err" && grep -q "^HTTP/1.1 " "$TMP/out"; then
    ok "examples/fetch.c: $(head -1 "$TMP/err" | cut -c8-) $(head -1 "$TMP/out" | tr -d '\r')"
else
    bad "examples/fetch.c: $(tail -1 "$TMP/err")"
fi
if build/test/spawn "$PWD/pqpipe" example.com >"$TMP/out" 2>"$TMP/err" \
   && grep -q "group X25519MLKEM768" "$TMP/err" && grep -q "^HTTP/1.1 200" "$TMP/out"; then
    ok "examples/spawn.c: $(head -1 "$TMP/err" | cut -c8-)"
else
    bad "examples/spawn.c: $(tail -1 "$TMP/err")"
fi

echo "result: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
