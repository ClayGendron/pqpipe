#!/bin/sh
# pki_matrix.sh PROBE PORT PKIDIR : the 31-case X.509 edge-case matrix
# against tests/snisrv.py (which picks the chain by SNI). Expected result
# per case: OK, or the handshake error (-17 bad, -18 expired, -19
# untrusted, -20 name). OK means the handshake passed and the whole
# 186-byte response arrived; snisrv.py then closes without close_notify,
# so tlsprobe prints READ_FAIL -2 for those. Exits nonzero on any mismatch.
P=$1; PORT=$2; K=$3
pass=0; fail=0
t() { # name cafile expect [verify-name]
  r=$($P 127.0.0.1 $PORT $1 ${2:-$K/cafile.pem} 0 $4 2>&1 | cut -c1-52)
  case "$r" in OK*|*"bytes=186"*) got=OK;; *) got=$(echo $r | awk '{print $2}');; esac
  if [ "$got" = "$3" ]; then v=pass; pass=$((pass + 1)); else v=MISMATCH; fail=$((fail + 1)); fi
  printf "    %-16s expect %-4s got %-52s %s\n" $1 $3 "$r" $v
}
t good.test "" OK
t p384leaf.test "" OK
t rsaleaf.test "" OK
t a.wild.test "" OK
t a.b.wild.test "" -20
t wild.test "" -20
t noca.test "" -17
t noku.test "" -17
t pathlen.test "" -17
t pathok.test "" OK
t eku.test "" -17
t kuleaf.test "" -17
t crit.test "" -17
t noncrit.test "" OK
t expint.test "" -18
t future.test "" -18
t expired.test "" -18
t gentime.test "" OK
t nosan.test "" -20
t rsaint.test "" OK
t rsa384.test "" OK
t rsachain.test "" OK
t v1.test "" -17
t namecleaf.test "" -17
t namecncleaf.test "" -17
t inteku.test "" -17
t intekucrit.test "" -17
t intekus.test "" OK
t rsa1024.test "" -17
t badsig.test "" -19 good.test
t order.test "" -19 good.test
t noint.test "" -19 good.test
t good.test $K/rroot.pem -19
t direct.test $K/cafile_direct.pem OK
t good.test $K/cafile_leafonly.pem OK
t badsig.test $K/cafile_leafonly.pem -19 good.test  # direct trust: exact DER SHA-256
t pinforge.test $K/cafile_leafonly.pem -19          # same subject+key, different SAN
t direct.test "" -19
echo "  PKI matrix: $pass passed, $fail mismatched (of $((pass + fail)))"
[ $fail -eq 0 ]
