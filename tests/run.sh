#!/bin/sh
# run.sh - pqpipe offline test suite (make test). Needs no Internet.
#
#   1. ML-KEM-768 known answers (ours + upstream gen_KAT hash)
#   2. unit tests, anchor regeneration, command-line handling, examples,
#      documentation (tests/docs.sh)
#   3. local OpenSSL s_server: groups, HRR, refusals, relay, half-close,
#      KeyUpdate, large transfer, fault hooks, record-level MITM
#   4. the 31-case X.509 PKI matrix against a Python ssl server
#
# Parts 3-4 need python3 and OpenSSL 3.5+ (X25519MLKEM768 in s_server):
# $OPENSSL, else Homebrew's. Without them those parts are SKIPPED, or
# fail with REQUIRE_ALL=1 (CI). The test PKI is generated at run time
# into a temporary directory and deleted afterwards.

cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)
BIN=$ROOT/pqpipe
T=$ROOT/build/test
PASS=0
FAIL=0
SKIP=0
PIDS=""
TMP=$(mktemp -d "${TMPDIR:-/tmp}/pqpipe-test.XXXXXX") || exit 1

cleanup() {
    for p in $PIDS; do kill $p 2>/dev/null; done
    wait 2>/dev/null
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

ok()   { PASS=$((PASS + 1)); echo "  ok    $*"; }
bad()  { FAIL=$((FAIL + 1)); echo "  FAIL  $*"; }
skip() {
    if [ "${REQUIRE_ALL:-0}" = 1 ]; then bad "$* (required, unavailable)"
    else SKIP=$((SKIP + 1)); echo "  SKIP  $*"; fi
}
check() { # description, then a command; passes if it succeeds
    d=$1; shift
    if "$@"; then ok "$d"; else bad "$d"; fi
}

echo "pqpipe offline tests"

# ------------------------------------------------------------------
echo "ML-KEM-768"
if out=$($T/kat); then ok "$out"; else bad "$out"; fi
KAT_WANT=8cff42556667edbd0fec7d0b2666d7710d80db71b684f8b4852a37ece2a4c844
if command -v shasum >/dev/null 2>&1; then SHA="shasum -a 256"; else SHA=sha256sum; fi
KAT_GOT=$($T/gen_kat | $SHA | cut -d' ' -f1)
if [ "$KAT_GOT" = "$KAT_WANT" ] && grep -q "kat-sha256: $KAT_WANT" vendor/mlkem-native/META.yml; then
    ok "upstream gen_KAT (100 vectors): sha256 $KAT_GOT matches META.yml"
else
    bad "upstream gen_KAT: sha256 $KAT_GOT, want $KAT_WANT"
fi

# ------------------------------------------------------------------
echo "unit / anchors / command line"
if out=$($T/unit anchors/*.pem); then ok "$out"; else bad "$out"; fi
if out=$($T/libcheck); then ok "$out (libpqpipe.a via pqpipe.h alone, -std=c89)"; else bad "libcheck: $out"; fi
check "examples/fetch.c and examples/spawn.c build with -pedantic -Werror" test -x $T/fetch -a -x $T/spawn
if sh tests/docs.sh $BIN > "$TMP/docs" 2>&1; then
    ok "$(cat "$TMP/docs")"
else
    cat "$TMP/docs"
    bad "docs match the code (tests/docs.sh)"
fi
if command -v python3 >/dev/null 2>&1; then
    python3 -I scripts/gen_anchors.py anchors/*.pem > "$TMP/anchors_data.h"
    check "src/anchors_data.h regenerates identically from anchors/" \
        cmp -s "$TMP/anchors_data.h" src/anchors_data.h
else
    skip "anchor regeneration (no python3)"
fi

# expect_exit STATUS PATTERN-IN-STDERR -- command...
expect_exit() {
    want=$1; pat=$2; shift 3
    "$@" >"$TMP/out" 2>"$TMP/err" </dev/null
    got=$?
    if [ $got -eq $want ] && grep -q -- "$pat" "$TMP/err" "$TMP/out"; then
        ok "exit $got: $(echo "$*" | sed "s|$ROOT/||") ($(head -1 "$TMP/err" "$TMP/out" | grep -v '^==' | head -1 | cut -c1-60))"
    else
        bad "$*: exit $got (want $want), stderr: $(head -1 "$TMP/err")"
    fi
}
expect_exit 2 "usage:" -- $BIN
VERSION=$(sed -n 's/^#define PQPIPE_VERSION "\(.*\)"$/\1/p' "$ROOT/src/pqpipe.h")
expect_exit 0 "^pqpipe $VERSION\$" -- $BIN -V
expect_exit 0 "usage:" -- $BIN -h
check "usage text has no \" TLS 1.\" (the -v handshake marker)" \
    sh -c "! $BIN -h 2>&1 | grep -q ' TLS 1\.'"
expect_exit 2 "usage:" -- $BIN -x example.com
expect_exit 2 "usage:" -- $BIN example.com example.org
expect_exit 2 "bad port" -- $BIN example.com:99999
expect_exit 2 "bad port" -- $BIN example.com:4294967739
expect_exit 2 "bad port" -- $BIN example.com:
expect_exit 2 "bad timeout" -- $BIN -t 0 example.com
expect_exit 2 "bad timeout" -- $BIN -t 3601 example.com
expect_exit 2 "bad timeout" -- $BIN -t abc example.com
expect_exit 2 "bad host name" -- $BIN "bad TLS 1.3, host"
expect_exit 2 "IP address" -- $BIN 127.0.0.1:443
expect_exit 2 "IP address" -- $BIN '[::1]:443'
expect_exit 2 "bad server name" -- $BIN -n "" example.com
expect_exit 2 "bad server name" -- $BIN -n "bad TLS 1.3, name" example.com
expect_exit 2 "cannot open CA file" -- $BIN -c /nonexistent.pem example.com
expect_exit 2 "cannot open CA file" -- env PQPIPE_CA_FILE=/nonexistent.pem $BIN example.com
expect_exit 2 "no usable certificates" -- $BIN -c Makefile example.com
expect_exit 1 "cannot connect" -- $BIN -n good.test 127.0.0.1:1
if command -v python3 >/dev/null 2>&1; then
    if python3 -I - "$BIN" <<'EOF'
import socket, subprocess, sys, threading, time
ls = socket.socket()
ls.bind(("127.0.0.1", 0))
ls.listen(1)
port = ls.getsockname()[1]
def drip():
    try:
        cn, _ = ls.accept()
        cn.sendall(b"\x16\x03\x03\x40\x00")
        for _ in range(30):
            time.sleep(0.2)
            cn.sendall(b"\x00")
    except OSError:
        pass
    finally:
        try: cn.close()
        except Exception: pass
        ls.close()
t = threading.Thread(target=drip, daemon=True)
t.start()
t0 = time.monotonic()
r = subprocess.run([sys.argv[1], "-t", "1", "-n", "good.test", "127.0.0.1:%d" % port],
                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
dt = time.monotonic() - t0
sys.exit(0 if r.returncode == 1 and dt < 3.5 else 1)
EOF
    then
        ok "-t 1 enforces overall deadline against slow-dripping peer"
    else
        bad "-t 1 did not enforce overall deadline against slow-dripping peer"
    fi
fi

# ------------------------------------------------------------------
# Local servers
OPENSSL=${OPENSSL:-}
if [ -z "$OPENSSL" ]; then
    for o in /opt/homebrew/bin/openssl /usr/local/opt/openssl@3/bin/openssl \
             /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/bin/openssl openssl; do
        if command -v $o >/dev/null 2>&1 && $o list -kem-algorithms 2>/dev/null | grep -qi mlkem768; then
            OPENSSL=$o; break
        fi
    done
fi
if [ -z "$OPENSSL" ] || ! command -v python3 >/dev/null 2>&1; then
    skip "local server tests (need python3 and OpenSSL 3.5+ with ML-KEM)"
    echo "result: $PASS passed, $FAIL failed, $SKIP skipped"
    [ $FAIL -eq 0 ]; exit
fi
export OPENSSL
echo "local servers ($($OPENSSL version | cut -d' ' -f1-2))"
K=$TMP/pki
if sh tests/mkpki.sh "$K" >"$TMP/mkpki.log" 2>&1; then
    ok "test PKI generated at run time ($(ls "$K"/*.pem | wc -l | tr -d ' ') PEM files in a temp dir)"
else
    bad "test PKI generation: $(tail -1 "$TMP/mkpki.log")"
    echo "result: $PASS passed, $FAIL failed, $SKIP skipped"
    exit 1
fi

PORT=$((20000 + $$ % 20000))
wait_port() { # PORT: wait until something listens
    python3 -I - "$1" <<'EOF'
import socket, sys, time
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", int(sys.argv[1])), 0.2).close(); sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
EOF
}
SPID=""
server() { # start: openssl s_server args (in $K), on a fresh $PORT
    PORT=$((PORT + 1))
    (cd "$K" && exec $OPENSSL s_server -accept 127.0.0.1:$PORT -quiet "$@") \
        >"$TMP/srv.out" 2>"$TMP/srv.err" &
    SPID=$!
    PIDS="$PIDS $SPID"
    wait_port $PORT
}
stop() { [ -n "$SPID" ] && kill $SPID 2>/dev/null; wait $SPID 2>/dev/null; SPID=""; }
GOOD="-cert good.pem -cert_chain int.pem -key good.key"
PQ="$BIN -v -c $K/cafile.pem -n good.test"
GET='GET / HTTP/1.0\r\n\r\n'

# group_case DESC EXPECT-EXIT EXPECT-STDERR-PATTERN s_server-args...
group_case() {
    d=$1; want=$2; pat=$3; shift 3
    server $GOOD -www "$@"
    printf "$GET" | $PQ 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
    got=$?
    stop
    if [ $got -eq $want ] && grep -q -- "$pat" "$TMP/err" \
       && { [ $want -ne 0 ] || grep -q "^HTTP/1.0 200 ok" "$TMP/out"; }; then
        ok "$d: exit $got, $(grep -o -- "$pat.*" "$TMP/err" | head -1 | cut -c1-60)"
    else
        bad "$d: exit $got (want $want): $(tail -1 "$TMP/err")"
    fi
}
strict_case() {
    d=$1; want=$2; pat=$3; shift 3
    server $GOOD -www "$@"
    printf "$GET" | $PQ -P 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
    got=$?
    stop
    if [ $got -eq $want ] && grep -q -- "$pat" "$TMP/err" \
       && { [ $want -ne 0 ] || grep -q "^HTTP/1.0 200 ok" "$TMP/out"; }; then
        ok "$d: exit $got, $(grep -o -- "$pat.*" "$TMP/err" | head -1 | cut -c1-60)"
    else
        bad "$d: exit $got (want $want): $(tail -1 "$TMP/err")"
    fi
}
group_case "server X25519MLKEM768" 0 "group X25519MLKEM768 (0x11ec)" -groups X25519MLKEM768
group_case "server secp384r1 only (HelloRetryRequest)" 0 "group secp384r1 (0x0018)" -groups secp384r1
group_case "server prefers secp384r1, has X25519MLKEM768" 0 "group X25519MLKEM768 (0x11ec)" -groups secp384r1:X25519MLKEM768
group_case "server X25519 only (HelloRetryRequest)" 0 "group x25519 (0x001d)" -groups X25519
group_case "server P-256 only (HelloRetryRequest)" 0 "group secp256r1 (0x0017)" -groups P-256
group_case "server stateless cookie HRR (X25519MLKEM768)" 0 "group X25519MLKEM768 (0x11ec)" -groups X25519MLKEM768 -stateless
group_case "server TLS_AES_256_GCM_SHA384 only" 0 "TLS_AES_256_GCM_SHA384" -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384
group_case "server TLS_AES_128_GCM_SHA256 only" 0 "TLS_AES_128_GCM_SHA256" -groups X25519MLKEM768 -ciphersuites TLS_AES_128_GCM_SHA256
group_case "server TLS 1.2 only: refused" 1 "alert 70 (protocol_version)" -tls1_2
group_case "server P-521 only: refused" 1 "alert 40 (handshake_failure)" -groups P-521
strict_case "strict -P with secp384r1 only" 0 "group secp384r1 (0x0018)" -groups secp384r1
strict_case "strict -P with P-256 only: refused" 1 "alert 40 (handshake_failure)" -groups P-256
strict_case "strict -P with X25519 only: refused" 1 "alert 40 (handshake_failure)" -groups X25519
server -cert rsaleaf.pem -cert_chain int.pem -key rsaleaf.key -www -groups X25519MLKEM768
printf "$GET" | $BIN -v -c $K/cafile.pem -n rsaleaf.test 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
got=$?
stop
if [ $got -eq 0 ] && grep -q "leaf RSA 2048, signature rsa_pss_rsae_sha" "$TMP/err" \
   && grep -q "^HTTP/1.0 200 ok" "$TMP/out"; then
    ok "server RSA certificate (RSA-PSS): exit 0, $(grep -o 'leaf RSA .*' "$TMP/err" | head -1)"
else
    bad "server RSA certificate (RSA-PSS): exit $got: $(tail -1 "$TMP/err")"
fi

# examples/spawn.c: pqpipe as a child process with pipes (as CodeOSX runs it)
server $GOOD -www -groups X25519MLKEM768
$T/spawn $BIN 127.0.0.1:$PORT -c $K/cafile.pem -n good.test >"$TMP/out" 2>"$TMP/err"
got=$?
stop
if [ $got -eq 0 ] && grep -q "^HTTP/1.0 200 ok" "$TMP/out" && grep -q "group X25519MLKEM768" "$TMP/err"; then
    ok "examples/spawn.c: $(head -1 "$TMP/err" | cut -c8-70)"
else
    bad "examples/spawn.c: exit $got, $(tail -1 "$TMP/err")"
fi

# name and trust failures through the command
server $GOOD -www -groups X25519MLKEM768
printf "$GET" | $BIN -c $K/cafile.pem -n other.test 127.0.0.1:$PORT >/dev/null 2>"$TMP/err"
check "wrong name: exit 1, $(cut -d: -f4- "$TMP/err" | cut -c2-60)" \
    grep -q "does not match the host name" "$TMP/err"
printf "$GET" | $BIN -n good.test 127.0.0.1:$PORT >/dev/null 2>"$TMP/err"
check "embedded roots only: $(cut -d: -f4- "$TMP/err" | cut -c2-60)" \
    grep -q "not trusted" "$TMP/err"
printf "$GET" | env PQPIPE_CA_FILE=$K/cafile.pem $BIN -n good.test 127.0.0.1:$PORT >"$TMP/out" 2>&1
check "PQPIPE_CA_FILE honoured" grep -q "^HTTP/1.0 200 ok" "$TMP/out"
stop

# relay: half-close, interactive, large transfer, KeyUpdate
server $GOOD -rev -groups X25519MLKEM768
printf 'hello\n' | $PQ 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
got=$?
stop
if [ $got -eq 0 ] && grep -q "^olleh" "$TMP/out"; then
    ok "half-close: stdin EOF sends close_notify, reply still read, exit 0 ($(tail -1 "$TMP/err" | cut -c9-70))"
else
    bad "half-close: exit $got, out $(head -c 40 "$TMP/out")"
fi

server $GOOD -rev -groups X25519MLKEM768
(printf 'abc\n'; sleep 1; printf 'def\n'; sleep 1) | $PQ 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
got=$?
stop
if [ $got -eq 0 ] && grep -q "^cba" "$TMP/out" && grep -q "^fed" "$TMP/out"; then
    ok "interactive relay with stdin held open (NewSessionTicket does not block stdin)"
else
    bad "interactive relay: exit $got, out $(tr '\n' ' ' < "$TMP/out" | head -c 60)"
fi

head -c 3000000 /dev/urandom > "$K/big.bin"
server $GOOD -WWW -groups X25519MLKEM768
printf 'GET /big.bin HTTP/1.0\r\n\r\n' | $PQ 127.0.0.1:$PORT 2>"$TMP/err" | tail -c 3000000 > "$TMP/big.out"
stop
if cmp -s "$K/big.bin" "$TMP/big.out"; then
    ok "3 MB download through the relay, byte-exact"
else
    bad "3 MB download differs ($(wc -c < "$TMP/big.out") bytes): $(tail -1 "$TMP/err")"
fi

(head -c 1000000 /dev/urandom | od -An -tx1 | tr -d ' \n'; printf '\n') | fold -w 1000 > "$TMP/up.txt"
server $GOOD -rev -groups X25519MLKEM768
$PQ 127.0.0.1:$PORT < "$TMP/up.txt" 2>"$TMP/err" > "$TMP/up.out"
got=$?
stop
rev "$TMP/up.txt" > "$TMP/up.rev" 2>/dev/null
if [ $got -eq 0 ] && cmp -s "$TMP/up.rev" "$TMP/up.out"; then
    ok "2 MB upload + echo (2000 lines reversed by the server), byte-exact"
else
    bad "upload/echo: exit $got, $(wc -c < "$TMP/up.out") bytes back: $(tail -1 "$TMP/err")"
fi

# KeyUpdate: the server sends k (no reply needed) and K (update_requested);
# then the client writes with its updated key and half-closes. (s_server's
# own q/Q commands drop the connection without close_notify.)
PORT=$((PORT + 1))
( sleep 1; echo s1; sleep 0.5; echo k; sleep 0.3; echo s2; sleep 0.3; echo K; sleep 0.3; echo s3;
  sleep 4; echo Q ) | (cd "$K" && exec $OPENSSL s_server -accept 127.0.0.1:$PORT $GOOD -groups X25519MLKEM768) \
    >"$TMP/srv.out" 2>&1 &
SPID=$!; PIDS="$PIDS $SPID"
wait_port $PORT
( sleep 3.2; echo c1-after-keyupdate; sleep 1 ) | $PQ 127.0.0.1:$PORT >"$TMP/out" 2>"$TMP/err"
got=$?
stop
if [ $got -eq 0 ] && [ "$(tr '\n' ' ' < "$TMP/out")" = "s1 s2 s3 " ] && grep -q "c1-after-keyupdate" "$TMP/srv.out"; then
    ok "KeyUpdate: read after k and K, our KeyUpdate reply and new write key accepted by the server"
else
    bad "KeyUpdate: exit $got, got '$(tr '\n' ' ' < "$TMP/out")', server saw: $(grep -c c1-after "$TMP/srv.out")"
fi

# fault hooks and verify-name via tlsprobe
server $GOOD -www -groups X25519MLKEM768
for c in "0 good.test:OK" "1 good.test:-7" "2 good.test:-6" "0 other.test:-20"; do
    f=${c%% *}; rest=${c#* }; vn=${rest%%:*}; want=${rest#*:}
    r=$($T/tlsprobe 127.0.0.1 $PORT good.test $K/cafile.pem $f $vn 2>&1)
    case "$r" in OK*) g=OK;; *) g=$(echo "$r" | awk '{print $2}');; esac
    check "tlsprobe fault=$f verify-name=$vn: $r" [ "$g" = "$want" ]
done
stop

# record-level MITM (tests/mitm.py) in front of a local server
mitm_case() { # mode groups expect [flags]
    server $GOOD -www -groups $2
    MP=$((PORT + 500))
    python3 -I tests/mitm.py $MP 127.0.0.1 $PORT $1 2>"$TMP/mitm.log" &
    MPID=$!
    sleep 0.7                       # mitm.py accepts exactly one connection
    r=$($T/tlsprobe 127.0.0.1 $MP good.test $K/cafile.pem 0 - "${4:-0}" 2>&1)
    kill $MPID 2>/dev/null; wait $MPID 2>/dev/null
    stop
    case "$r" in OK*) g=OK;; *) g=$(echo "$r" | awk '{print $1 " " $2}');; esac
    case "|$3|" in *"|$g|"*) ok "mitm $1 ($2): $r";; *) bad "mitm $1 ($2): $r, want $3";; esac
}
mitm_case pass X25519MLKEM768 OK
mitm_case pass secp384r1 OK
mitm_case tamper-ch X25519MLKEM768 "HANDSHAKE_FAIL -4"
mitm_case tamper-shrand X25519MLKEM768 "HANDSHAKE_FAIL -4"
mitm_case shver X25519MLKEM768 "HANDSHAKE_FAIL -5"
# TLS 1.2 ServerHello refused (-5), or the server itself refuses (alert 40)
mitm_case downgrade13 X25519MLKEM768 "HANDSHAKE_FAIL -5|HANDSHAKE_FAIL -296"
# forged HRR: transcript differs from the server's (-4); a server without
# secp384r1 answers CH2 with a second HRR, which is refused (-3)
mitm_case fake-hrr X25519MLKEM768:secp384r1 "HANDSHAKE_FAIL -4"
mitm_case fake-hrr X25519MLKEM768 "HANDSHAKE_FAIL -3"
mitm_case hrr-p521 secp384r1 "HANDSHAKE_FAIL -5"
mitm_case hrr-p256 secp384r1 "HANDSHAKE_FAIL -5" 1
mitm_case hrr-x25519 secp384r1 "HANDSHAKE_FAIL -5" 1
mitm_case trunc-hs X25519MLKEM768 "HANDSHAKE_FAIL -2"
mitm_case tamper-23:1 X25519MLKEM768 "HANDSHAKE_FAIL -4"
mitm_case drop-23:2 X25519MLKEM768 "HANDSHAKE_FAIL -4"
mitm_case dup-23:3 X25519MLKEM768 "HANDSHAKE_FAIL -4"
mitm_case cut-23:3 X25519MLKEM768 "HANDSHAKE_FAIL -2"
mitm_case tamper-23:6 X25519MLKEM768 "READ_FAIL -4"
mitm_case trunc-23:6 X25519MLKEM768 "READ_FAIL -2"

# ------------------------------------------------------------------
echo "X.509 PKI matrix (Python ssl server picks the chain by SNI)"
PORT=$((PORT + 1))
python3 -I tests/snisrv.py $PORT "$K" >"$TMP/sni.log" 2>&1 &
SNIPID=$!; PIDS="$PIDS $SNIPID"
wait_port $PORT
if sh tests/pki_matrix.sh $T/tlsprobe $PORT "$K" > "$TMP/pki.out"; then
    cat "$TMP/pki.out"; ok "$(tail -1 "$TMP/pki.out" | sed 's/^ *//')"
else
    cat "$TMP/pki.out"; bad "$(tail -1 "$TMP/pki.out" | sed 's/^ *//')"
fi
kill $SNIPID 2>/dev/null

echo "result: $PASS passed, $FAIL failed, $SKIP skipped"
[ $FAIL -eq 0 ]
