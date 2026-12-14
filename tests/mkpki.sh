#!/bin/sh
# mkpki.sh DIR : generate the X.509 edge-case test PKI into DIR (keys,
# certificates, server chains, CA files). Run-time only: nothing generated
# here is ever committed. Needs OpenSSL 3.4+ for -not_before/-not_after
# ($OPENSSL; tests/run.sh picks one with ML-KEM, so 3.5+).
set -e
O=${OPENSSL:-openssl}
mkdir -p "$1"
cd "$1"
key() { # name type
  case $2 in
    p256) $O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out $1.key 2>/dev/null;;
    p384) $O genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out $1.key 2>/dev/null;;
    rsa)  $O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out $1.key 2>/dev/null;;
  esac
}
# cert NAME KEYTYPE ISSUER(or self) DIGEST "EXTS" [notbefore notafter] [subject]
cert() {
  n=$1; kt=$2; iss=$3; dg=$4; ext=$5; nb=$6; na=$7; subj=${8:-/CN=$n}
  key $n $kt
  printf "%b\n" "$ext" > $n.ext
  $O req -new -key $n.key -subj "$subj" -out $n.csr 2>/dev/null
  if [ "$iss" = self ]; then ca="-key $n.key"; else ca="-CA $iss.pem -CAkey $iss.key"; fi
  dates="-days 400"; [ -n "$nb" ] && dates="-not_before $nb -not_after $na"
  $O x509 -req -in $n.csr $ca -$dg $dates -extfile $n.ext -set_serial 0x$($O rand -hex 8) -out $n.pem 2>/dev/null
}
CAEXT="basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign"
LEAF() { echo "subjectAltName=DNS:$1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth"; }
cert root p384 self sha384 "$CAEXT"
cert int p256 root sha384 "$CAEXT"
cert rroot rsa self sha256 "$CAEXT"
cert good p256 int sha256 "$(LEAF good.test)"
cert p384leaf p384 int sha256 "$(LEAF p384leaf.test)"
cert wild p256 int sha256 "$(LEAF '*.wild.test')"
cert int_noca p256 root sha384 "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign"
cert noca p256 int_noca sha256 "$(LEAF noca.test)"
cert int_noku p256 root sha384 "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature"
cert noku p256 int_noku sha256 "$(LEAF noku.test)"
cert int_pl0 p256 root sha384 "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign"
cert int_pl0b p256 int_pl0 sha256 "$CAEXT"
cert pathlen p256 int_pl0b sha256 "$(LEAF pathlen.test)"
cert int_pl1 p256 root sha384 "basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign"
cert int_pl1b p256 int_pl1 sha256 "$CAEXT"
cert pathok p256 int_pl1b sha256 "$(LEAF pathok.test)"
cert eku p256 int sha256 "subjectAltName=DNS:eku.test\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth"
cert kuleaf p256 int sha256 "subjectAltName=DNS:kuleaf.test\nkeyUsage=critical,keyEncipherment"
cert crit p256 int sha256 "$(LEAF crit.test)\n1.2.3.4.5=critical,ASN1:NULL"
cert noncrit p256 int sha256 "$(LEAF noncrit.test)\n1.2.3.4.5=ASN1:NULL"
cert int_exp p256 root sha384 "$CAEXT" 20200101000000Z 20210101000000Z
cert expint p256 int_exp sha256 "$(LEAF expint.test)"
cert future p256 int sha256 "$(LEAF future.test)" 20400101000000Z 20410101000000Z
cert expired p256 int sha256 "$(LEAF expired.test)" 20200101000000Z 20210101000000Z
cert gentime p256 int sha256 "$(LEAF gentime.test)" 20250101000000Z 20510101000000Z
cert nosan p256 int sha256 "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature" "" "" /CN=nosan.test
cert rsaint p256 rroot sha256 "$(LEAF rsaint.test)"
cert rsa384 p256 rroot sha384 "$(LEAF rsa384.test)"
cert rint rsa rroot sha256 "$CAEXT"
cert rsachain p256 rint sha256 "$(LEAF rsachain.test)"
cert v1int p256 root sha384 ""
cert v1 p256 v1int sha256 "$(LEAF v1.test)"
cert namec p256 root sha384 "$CAEXT\nnameConstraints=critical,permitted;DNS:namec.test"
cert namecleaf p256 namec sha256 "$(LEAF namecleaf.test)"
cert namecnc p256 root sha384 "$CAEXT\nnameConstraints=permitted;DNS:namecnc.test"
cert namecncleaf p256 namecnc sha256 "$(LEAF namecncleaf.test)"
cert int_eku p256 root sha384 "$CAEXT\nextendedKeyUsage=emailProtection"
cert inteku p256 int_eku sha256 "$(LEAF inteku.test)"
cert int_ekucrit p256 root sha384 "$CAEXT\nextendedKeyUsage=critical,emailProtection"
cert intekucrit p256 int_ekucrit sha256 "$(LEAF intekucrit.test)"
cert int_ekus p256 root sha384 "$CAEXT\nextendedKeyUsage=serverAuth"
cert intekus p256 int_ekus sha256 "$(LEAF intekus.test)"
$O genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out rint1024.key 2>/dev/null
printf "%b\n" "$CAEXT" > rint1024.ext
$O req -new -key rint1024.key -subj "/CN=rint1024" -out rint1024.csr 2>/dev/null
$O x509 -req -in rint1024.csr -CA rroot.pem -CAkey rroot.key -sha256 -days 400 -extfile rint1024.ext -set_serial 0x$($O rand -hex 8) -out rint1024.pem 2>/dev/null
cert rsa1024 p256 rint1024 sha256 "$(LEAF rsa1024.test)"
# Forged cert with good's subject and key, but a different SAN (pin bypass check)
cp good.key pinforge.key
printf "%b\n" "$(LEAF pinforge.test)" > pinforge.ext
$O req -new -key pinforge.key -subj "/CN=good" -out pinforge.csr 2>/dev/null
$O x509 -req -in pinforge.csr -key pinforge.key -sha256 -days 400 -extfile pinforge.ext -set_serial 0x$($O rand -hex 8) -out pinforge.pem 2>/dev/null
cert direct p256 self sha256 "$(LEAF direct.test)"
cert rsaleaf rsa int sha256 "$(LEAF rsaleaf.test)"
# corrupted signature: flip one byte near the end of good's signature
$O x509 -in good.pem -outform DER -out good.der
python3 -I -c "
d=bytearray(open('good.der','rb').read()); d[-3]^=1; open('badsig.der','wb').write(d)"
$O x509 -inform DER -in badsig.der -out badsig.pem; cp good.key badsig.key
# chains (leaf + intermediates) for the server
ch() { n=$1; shift; cat $n.pem "$@" > chain_$n.pem; }
ch good int.pem; ch p384leaf int.pem; ch wild int.pem; ch noca int_noca.pem; ch noku int_noku.pem
ch pathlen int_pl0b.pem int_pl0.pem; ch pathok int_pl1b.pem int_pl1.pem; ch eku int.pem; ch kuleaf int.pem
ch crit int.pem; ch noncrit int.pem; ch expint int_exp.pem; ch future int.pem; ch expired int.pem; ch gentime int.pem
ch nosan int.pem; ch rsaint; ch rsa384; ch rsachain rint.pem; ch v1 v1int.pem; ch namecleaf namec.pem
ch namecncleaf namecnc.pem; ch inteku int_eku.pem; ch intekucrit int_ekucrit.pem; ch intekus int_ekus.pem
ch rsa1024 rint1024.pem; ch pinforge
ch direct; ch badsig int.pem; ch rsaleaf int.pem
cat good.pem root.pem int.pem > chain_order.pem; cp good.key order.key   # wrong order: leaf, root, int
cat good.pem > chain_noint.pem; cp good.key noint.key                      # missing intermediate
cat root.pem rroot.pem > cafile.pem
cat direct.pem > cafile_direct.pem
cat good.pem > cafile_leafonly.pem
