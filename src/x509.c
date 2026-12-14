/*
 * x509.c - narrow X.509 chain validation (see internal.h)
 *
 * Checks what a TLS client needs and nothing more: DER structure (with
 * bounds checks everywhere), issuer/subject chaining, signatures
 * (ECDSA P-256/P-384 with SHA-256/384, RSA PKCS#1 v1.5 with SHA-256/384),
 * validity dates, basicConstraints / keyUsage / pathLen on CA
 * certificates, keyUsage / extKeyUsage on the end-entity certificate,
 * subjectAltName dNSName host matching (one leading "*." wildcard), and
 * rejection of unknown critical extensions. All signature arithmetic is
 * BearSSL's.
 *
 * Path rules:
 *   - the chain is used as sent, leaf first; no reordering or fetching;
 *   - direct trust: a non-CA anchor whose exact DER SHA-256 matches the leaf;
 *   - otherwise walk up: stop at the first certificate whose issuer DN
 *     equals a CA anchor's DN and whose signature that anchor's key
 *     verifies; certificates after it are never parsed;
 *   - each step up requires issuer DN == parent subject DN (byte exact),
 *     parent is a v3 CA (basicConstraints cA), keyCertSign if keyUsage is
 *     present, serverAuth/anyEKU if extKeyUsage is present,
 *     pathLenConstraint respected, parent in its validity period, and the
 *     child's signature verifies with the parent's key.
 *
 * C89. Compatible with Mac OS X 10.0+.
 */

#include "internal.h"

#include <string.h>

typedef struct {
    const unsigned char *tbs;       /* whole TBSCertificate TLV (signed) */
    size_t tbs_len;
    int hash;                       /* 0: SHA-256, 1: SHA-384 */
    int rsa;                        /* signature algorithm is RSA */
    const unsigned char *sig;
    size_t sig_len;
    const unsigned char *issuer;    /* whole Name TLVs */
    size_t issuer_len;
    const unsigned char *subject;
    size_t subject_len;
    long nb_day, na_day;            /* validity, days since 1970-01-01 */
    long nb_sec, na_sec;            /* and seconds into that day */
    br_x509_pkey key;
    int version;                    /* 0 = v1 ... 2 = v3 */
    int ca;                         /* basicConstraints cA */
    int pathlen;                    /* -1: no constraint */
    int ku;                         /* keyUsage first byte, -1: absent */
    int eku;                        /* -1 absent, 0 no serverAuth, 1 ok */
    const unsigned char *san;       /* GeneralNames content, or NULL */
    size_t san_len;
} cert_t;

#define OID_EQ(v, n, oid) ((n) == sizeof(oid) && memcmp((v), (oid), sizeof(oid)) == 0)

static const unsigned char OID_ECDSA256[] = { 0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02 };
static const unsigned char OID_ECDSA384[] = { 0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x03 };
static const unsigned char OID_RSA256[]   = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0B };
static const unsigned char OID_RSA384[]   = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x0C };
static const unsigned char OID_RSAKEY[]   = { 0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x01,0x01 };
static const unsigned char OID_ECKEY[]    = { 0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01 };
static const unsigned char OID_P256[]     = { 0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
static const unsigned char OID_P384[]     = { 0x2B,0x81,0x04,0x00,0x22 };
static const unsigned char OID_SERVERAUTH[] = { 0x2B,0x06,0x01,0x05,0x05,0x07,0x03,0x01 };
static const unsigned char OID_ANYEKU[]   = { 0x55,0x1D,0x25,0x00 };

/* Extensions we process: 2.5.29.x with x = 15 KU, 17 SAN, 19 BC, 37 EKU */
#define EXT_KU   15
#define EXT_SAN  17
#define EXT_BC   19
#define EXT_EKU  37

int pqp_x509_der(const unsigned char **p, const unsigned char *end, int tag,
             const unsigned char **val, size_t *len)
{
    const unsigned char *q;
    size_t n;
    int k;

    q = *p;
    if (end - q < 2 || q[0] != tag) {
        return -1;
    }
    n = q[1];
    q += 2;
    if (n & 0x80) {
        k = (int)(n & 0x7F);
        /* DER: 1..3 length bytes, minimal encoding */
        if (k < 1 || k > 3 || end - q < k || q[0] == 0) {
            return -1;
        }
        for (n = 0; k > 0; k--) {
            n = (n << 8) | *q++;
        }
        if (n < 0x80) {
            return -1;
        }
    }
    if ((size_t)(end - q) < n) {
        return -1;
    }
    *val = q;
    *len = n;
    *p = q + n;
    return 0;
}

/* TLV at *p whose whole encoding (header included) is returned. */
static int der_whole(const unsigned char **p, const unsigned char *end, int tag,
                     const unsigned char **tlv, size_t *tlv_len)
{
    const unsigned char *v;
    size_t n;

    *tlv = *p;
    if (pqp_x509_der(p, end, tag, &v, &n) != 0) {
        return -1;
    }
    *tlv_len = (size_t)(*p - *tlv);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Time                                                                */
/* ------------------------------------------------------------------ */

static int digits(const unsigned char *s, int n)
{
    int v;

    v = 0;
    while (n-- > 0) {
        if (*s < '0' || *s > '9') {
            return -1;
        }
        v = v * 10 + (*s++ - '0');
    }
    return v;
}

/* UTCTime or GeneralizedTime, "Z" form only (as RFC 5280 requires). */
static int der_time(const unsigned char **p, const unsigned char *end,
                    long *day, long *sec)
{
    static const unsigned char mdays[12] = { 31,29,31,30,31,30,31,31,30,31,30,31 };
    const unsigned char *v;
    size_t n;
    int y, m, d, hh, mm, ss, w;
    long era, yoe, doy;

    if (*p >= end) {
        return -1;
    }
    w = (**p == 0x18) ? 4 : 2;
    if (pqp_x509_der(p, end, w == 4 ? 0x18 : 0x17, &v, &n) != 0
        || n != (size_t)(w + 11) || v[n - 1] != 'Z') {
        return -1;
    }
    y = digits(v, w);
    v += w;
    m = digits(v, 2);
    d = digits(v + 2, 2);
    hh = digits(v + 4, 2);
    mm = digits(v + 6, 2);
    ss = digits(v + 8, 2);
    if (y < 0 || m < 1 || m > 12 || d < 1 || d > mdays[m - 1]
        || hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 59) {
        return -1;
    }
    if (w == 2) {
        y += (y < 50) ? 2000 : 1900;
    }
    if (m == 2 && d == 29 && (y % 4 != 0 || (y % 100 == 0 && y % 400 != 0))) {
        return -1;
    }
    /* days from civil (proleptic Gregorian), 0 = 1970-01-01 */
    if (m <= 2) {
        y--;
    }
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153L * (m > 2 ? m - 3 : m + 9) + 2) / 5 + d - 1;
    *day = era * 146097L + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468L;
    *sec = (long)hh * 3600L + mm * 60L + ss;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Certificate parsing                                                 */
/* ------------------------------------------------------------------ */

/* Strict non-negative DER INTEGER: strip minimal sign-padding zero. */
static int der_uint(const unsigned char **v, size_t *n)
{
    if (*n == 0 || (**v & 0x80)) {
        return -1;
    }
    if (**v == 0) {
        if (*n == 1) {
            return 0;
        }
        if (((*v)[1] & 0x80) == 0) {
            return -1;              /* non-minimal leading zero */
        }
        (*v)++;
        (*n)--;
    }
    return 0;
}

static int parse_spki(const unsigned char **p, const unsigned char *end,
                      br_x509_pkey *key)
{
    const unsigned char *k, *ke, *a, *ae, *o, *b, *be;
    size_t n, on;

    memset(key, 0, sizeof(*key));
    if (pqp_x509_der(p, end, 0x30, &k, &n) != 0) return -1;
    ke = k + n;
    if (pqp_x509_der(&k, ke, 0x30, &a, &n) != 0) return -1;
    ae = a + n;
    if (pqp_x509_der(&a, ae, 0x06, &o, &on) != 0) return -1;
    if (OID_EQ(o, on, OID_ECKEY)) {
        if (pqp_x509_der(&a, ae, 0x06, &o, &on) != 0) return -1;
        key->key_type = BR_KEYTYPE_EC;
        if (OID_EQ(o, on, OID_P256)) {
            key->key.ec.curve = BR_EC_secp256r1;
        } else if (OID_EQ(o, on, OID_P384)) {
            key->key.ec.curve = BR_EC_secp384r1;
        } else {
            return -1;
        }
    } else if (OID_EQ(o, on, OID_RSAKEY)) {
        key->key_type = BR_KEYTYPE_RSA;
        if (a < ae && (pqp_x509_der(&a, ae, 0x05, &o, &on) != 0 || on != 0)) {
            return -1;
        }
    } else {
        return -1;
    }
    if (a != ae) return -1;
    if (pqp_x509_der(&k, ke, 0x03, &b, &n) != 0 || k != ke || n < 2 || b[0] != 0) {
        return -1;
    }
    b++;
    n--;
    if (key->key_type == BR_KEYTYPE_EC) {
        if (b[0] != 0x04
            || n != (key->key.ec.curve == BR_EC_secp256r1 ? 65u : 97u)) {
            return -1;
        }
        key->key.ec.q = (unsigned char *)b;
        key->key.ec.qlen = n;
        return 0;
    }
    be = b + n;
    if (pqp_x509_der(&b, be, 0x30, &a, &n) != 0 || b != be) return -1;
    ae = a + n;
    /* RSA modulus: 2048..4096 bits, odd; public exponent: odd, 3 <= e < 2^32. */
    if (pqp_x509_der(&a, ae, 0x02, &o, &on) != 0 || der_uint(&o, &on) != 0
        || on < 256 || on > 512 || (o[on - 1] & 1) == 0) {
        return -1;
    }
    key->key.rsa.n = (unsigned char *)o;
    key->key.rsa.nlen = on;
    if (pqp_x509_der(&a, ae, 0x02, &o, &on) != 0 || der_uint(&o, &on) != 0
        || on < 1 || on > 4 || (o[on - 1] & 1) == 0
        || (on == 1 && o[0] < 3) || a != ae) {
        return -1;
    }
    key->key.rsa.e = (unsigned char *)o;
    key->key.rsa.elen = on;
    return 0;
}

static int parse_exts(const unsigned char *p, const unsigned char *end, cert_t *c)
{
    const unsigned char *s, *se, *x, *xe, *o, *v, *ve, *b;
    size_t n, on, vn, bn;
    unsigned seen, bit;
    int id, crit;

    if (pqp_x509_der(&p, end, 0xA3, &v, &n) != 0 || p != end) return -1;
    ve = v + n;
    if (pqp_x509_der(&v, ve, 0x30, &s, &n) != 0 || v != ve || n == 0) return -1;
    se = s + n;
    seen = 0;
    while (s < se) {
        if (pqp_x509_der(&s, se, 0x30, &x, &n) != 0) return -1;
        xe = x + n;
        if (pqp_x509_der(&x, xe, 0x06, &o, &on) != 0) return -1;
        crit = 0;
        if (x < xe && *x == 0x01) {
            if (pqp_x509_der(&x, xe, 0x01, &b, &bn) != 0 || bn != 1) return -1;
            crit = b[0] != 0;
        }
        if (pqp_x509_der(&x, xe, 0x04, &v, &vn) != 0 || x != xe) return -1;
        ve = v + vn;
        id = (on == 3 && o[0] == 0x55 && o[1] == 0x1D) ? o[2] : 0;
        if (id == 30) {
            return -1;              /* nameConstraints unsupported: fail closed */
        }
        if (id != EXT_KU && id != EXT_SAN && id != EXT_BC && id != EXT_EKU) {
            if (crit) {
                return -1;          /* unknown critical extension */
            }
            continue;
        }
        bit = 1u << (id & 7);       /* 15, 17, 19, 37: distinct low bits */
        if (seen & bit) {
            return -1;              /* duplicate extension */
        }
        seen |= bit;
        switch (id) {
        case EXT_BC:
            if (pqp_x509_der(&v, ve, 0x30, &b, &bn) != 0 || v != ve) return -1;
            v = b;
            ve = b + bn;
            if (v < ve && *v == 0x01) {
                if (pqp_x509_der(&v, ve, 0x01, &b, &bn) != 0 || bn != 1) return -1;
                c->ca = b[0] != 0;
            }
            if (v < ve) {
                if (pqp_x509_der(&v, ve, 0x02, &b, &bn) != 0 || bn != 1
                    || (b[0] & 0x80)) {
                    return -1;
                }
                c->pathlen = b[0];
            }
            if (v != ve) return -1;
            break;
        case EXT_KU:
            if (pqp_x509_der(&v, ve, 0x03, &b, &bn) != 0 || v != ve || bn < 1
                || b[0] > 7 || (bn == 1 && b[0] != 0)
                || (bn > 1 && (b[bn - 1] & ((1u << b[0]) - 1u)) != 0)) {
                return -1;
            }
            c->ku = bn > 1 ? b[1] : 0;
            break;
        case EXT_SAN:
            if (pqp_x509_der(&v, ve, 0x30, &b, &bn) != 0 || v != ve) return -1;
            c->san = b;
            c->san_len = bn;
            break;
        default: /* EXT_EKU */
            if (pqp_x509_der(&v, ve, 0x30, &b, &bn) != 0 || v != ve) return -1;
            v = b;
            ve = b + bn;
            c->eku = 0;
            while (v < ve) {
                if (pqp_x509_der(&v, ve, 0x06, &o, &on) != 0) return -1;
                if (OID_EQ(o, on, OID_SERVERAUTH) || OID_EQ(o, on, OID_ANYEKU)) {
                    c->eku = 1;
                }
            }
            break;
        }
    }
    return 0;
}

static int parse_cert(const unsigned char *der, size_t len, cert_t *c, int anchor)
{
    const unsigned char *p, *e, *t, *te, *v, *alg, *a, *ae, *o;
    size_t n, alg_len, on;

    memset(c, 0, sizeof(*c));
    c->pathlen = -1;
    c->ku = -1;
    c->eku = -1;
    p = der;
    if (pqp_x509_der(&p, der + len, 0x30, &v, &n) != 0 || p != der + len) return -1;
    p = v;
    e = v + n;
    if (der_whole(&p, e, 0x30, &c->tbs, &c->tbs_len) != 0) return -1;
    if (der_whole(&p, e, 0x30, &alg, &alg_len) != 0) return -1;
    if (pqp_x509_der(&p, e, 0x03, &c->sig, &c->sig_len) != 0 || p != e
        || c->sig_len < 2 || c->sig[0] != 0) {
        return -1;
    }
    c->sig++;
    c->sig_len--;

    /* signatureAlgorithm */
    a = alg;
    if (pqp_x509_der(&a, alg + alg_len, 0x30, &v, &n) != 0) return -1;
    a = v;
    ae = v + n;
    if (pqp_x509_der(&a, ae, 0x06, &o, &on) != 0) return -1;
    if (OID_EQ(o, on, OID_ECDSA256) || OID_EQ(o, on, OID_ECDSA384)) {
        c->hash = o[7] == 0x03;
    } else if (OID_EQ(o, on, OID_RSA256) || OID_EQ(o, on, OID_RSA384)) {
        c->rsa = 1;
        c->hash = o[8] == 0x0C;
        if (a < ae && (pqp_x509_der(&a, ae, 0x05, &v, &n) != 0 || n != 0)) {
            return -1;
        }
    } else if (anchor) {
        a = ae;                     /* an anchor's own signature is not used */
    } else {
        return -1;
    }
    if (a != ae) return -1;

    /* tbsCertificate */
    t = c->tbs;
    if (pqp_x509_der(&t, c->tbs + c->tbs_len, 0x30, &v, &n) != 0) return -1;
    t = v;
    te = v + n;
    if (t < te && *t == 0xA0) {
        if (pqp_x509_der(&t, te, 0xA0, &v, &n) != 0) return -1;
        a = v;
        if (pqp_x509_der(&a, v + n, 0x02, &o, &on) != 0 || a != v + n
            || on != 1 || o[0] > 2) {
            return -1;
        }
        c->version = o[0];
    }
    if (pqp_x509_der(&t, te, 0x02, &v, &n) != 0 || n == 0) return -1;   /* serial */
    a = t;
    if (pqp_x509_der(&t, te, 0x30, &v, &n) != 0) return -1;             /* signature */
    if ((size_t)(t - a) != alg_len || memcmp(a, alg, alg_len) != 0) return -1;
    if (der_whole(&t, te, 0x30, &c->issuer, &c->issuer_len) != 0) return -1;
    if (pqp_x509_der(&t, te, 0x30, &v, &n) != 0) return -1;             /* validity */
    a = v;
    if (der_time(&a, v + n, &c->nb_day, &c->nb_sec) != 0
        || der_time(&a, v + n, &c->na_day, &c->na_sec) != 0 || a != v + n) {
        return -1;
    }
    if (der_whole(&t, te, 0x30, &c->subject, &c->subject_len) != 0) return -1;
    if (parse_spki(&t, te, &c->key) != 0) return -1;
    if (c->version >= 1 && t < te && *t == 0x81
        && pqp_x509_der(&t, te, 0x81, &v, &n) != 0) {
        return -1;
    }
    if (c->version >= 1 && t < te && *t == 0x82
        && pqp_x509_der(&t, te, 0x82, &v, &n) != 0) {
        return -1;
    }
    if (t < te) {
        if (c->version != 2) return -1;
        return parse_exts(t, te, c);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Checks                                                              */
/* ------------------------------------------------------------------ */

static int in_validity(const cert_t *c, long day, long sec)
{
    return (c->nb_day < day || (c->nb_day == day && c->nb_sec <= sec))
        && (day < c->na_day || (day == c->na_day && sec <= c->na_sec));
}

static int lc(int ch)
{
    return (ch >= 'A' && ch <= 'Z') ? ch + 32 : ch;
}

static int same_name(const unsigned char *a, const char *b, size_t n)
{
    while (n-- > 0) {
        if (lc(*a++) != lc((unsigned char)*b++)) {
            return 0;
        }
    }
    return 1;
}

/* dNSName pattern vs host: exact, or "*.rest" for exactly one leftmost label. */
static int name_match(const unsigned char *pat, size_t plen, const char *host)
{
    size_t hlen;
    const char *dot;

    hlen = strlen(host);
    if (plen >= 2 && pat[0] == '*' && pat[1] == '.') {
        dot = strchr(host, '.');
        if (dot == NULL || dot == host || plen < 5
            || pat[2] == '.' || pat[plen - 1] == '.'
            || memchr(pat + 2, '.', plen - 2) == NULL) {
            return 0;               /* no "*.com", "*.com.", "*..com", empty label */
        }
        return (size_t)(host + hlen - dot) == plen - 1
            && same_name(pat + 1, dot, plen - 1);
    }
    return plen == hlen && plen > 0 && same_name(pat, host, plen);
}

static int host_ok(const cert_t *c, const char *host)
{
    const unsigned char *p, *e, *v;
    size_t n;
    int matched;

    if (c->san == NULL || c->san_len == 0) {
        return 0;
    }
    p = c->san;
    e = p + c->san_len;
    matched = 0;
    while (p < e) {
        if (*p == 0x82) {
            if (pqp_x509_der(&p, e, 0x82, &v, &n) != 0) return 0;
            if (name_match(v, n, host)) matched = 1;
        } else if (e - p < 2 || pqp_x509_der(&p, e, *p, &v, &n) != 0) {
            return 0;
        }
    }
    return matched;
}

size_t pqp_x509_hash(int sha384, const void *data, size_t len, unsigned char *out)
{
    union {
        br_sha256_context s256;
        br_sha384_context s384;
    } h;

    if (sha384) {
        br_sha384_init(&h.s384);
        br_sha384_update(&h.s384, data, len);
        br_sha384_out(&h.s384, out);
        return 48;
    }
    br_sha256_init(&h.s256);
    br_sha256_update(&h.s256, data, len);
    br_sha256_out(&h.s256, out);
    return 32;
}

int pqp_x509_ecdsa_vrfy(const unsigned char *hv, size_t hl,
                        const br_ec_public_key *pk,
                        const unsigned char *sig, size_t slen)
{
    const unsigned char *p, *e, *seq, *se, *rv, *sv;
    size_t n, rn, sn;

    p = sig;
    e = sig + slen;
    if (pqp_x509_der(&p, e, 0x30, &seq, &n) != 0 || p != e) {
        return 0;
    }
    se = seq + n;
    if (pqp_x509_der(&seq, se, 0x02, &rv, &rn) != 0 || der_uint(&rv, &rn) != 0
        || (rn == 1 && rv[0] == 0)) {
        return 0;
    }
    if (pqp_x509_der(&seq, se, 0x02, &sv, &sn) != 0 || der_uint(&sv, &sn) != 0
        || (sn == 1 && sv[0] == 0) || seq != se) {
        return 0;
    }
    return br_ecdsa_i31_vrfy_asn1(&br_ec_prime_i31, hv, hl, pk, sig, slen) == 1;
}

/* RFC 8017 9.1.2 EMSA-PSS-VERIFY (MGF1 with same hash, sLen == hLen). */
int pqp_x509_rsapss_vrfy(int sha384, const unsigned char *hv, size_t hl,
                         const br_rsa_public_key *pk,
                         const unsigned char *sig, size_t slen)
{
    unsigned char em[512], seed[52], mask[48], m2[8 + 48 + 48], h2[48];
    unsigned char *emp, *h, top_mask, b0;
    size_t emlen, modbits, embits, dblen, pslen, off, i, k;
    unsigned long ctr;
    unsigned msb, unused;
    volatile unsigned diff;

    if (pk == NULL || sig == NULL || hv == NULL
        || hl != (sha384 ? 48u : 32u)
        || pk->nlen < 256 || pk->nlen > sizeof(em) || slen != pk->nlen) {
        return 0;
    }
    memcpy(em, sig, slen);
    if (br_rsa_i31_public(em, slen, pk) != 1) {
        return 0;
    }
    b0 = pk->n[0];
    msb = 0;
    while (b0 != 0) {
        msb++;
        b0 >>= 1;
    }
    if (msb == 0) {
        return 0;
    }
    modbits = (pk->nlen - 1) * 8 + msb;
    embits = modbits - 1;
    emlen = (embits + 7) / 8;
    emp = em;
    if (emlen == slen - 1) {
        if (em[0] != 0) {
            return 0;
        }
        emp = em + 1;
    } else if (emlen != slen) {
        return 0;
    }
    if (emlen < 2 * hl + 2 || emp[emlen - 1] != 0xBC) {
        return 0;
    }
    dblen = emlen - hl - 1;
    h = emp + dblen;
    unused = (unsigned)(8 * emlen - embits);
    top_mask = unused > 0 ? (unsigned char)(0xFFu << (8 - unused)) : 0;
    if ((emp[0] & top_mask) != 0) {
        return 0;
    }
    memcpy(seed, h, hl);
    off = 0;
    ctr = 0;
    while (off < dblen) {
        seed[hl]     = (unsigned char)(ctr >> 24);
        seed[hl + 1] = (unsigned char)(ctr >> 16);
        seed[hl + 2] = (unsigned char)(ctr >> 8);
        seed[hl + 3] = (unsigned char)ctr;
        pqp_x509_hash(sha384, seed, hl + 4, mask);
        k = dblen - off;
        if (k > hl) {
            k = hl;
        }
        for (i = 0; i < k; i++) {
            emp[off + i] ^= mask[i];
        }
        off += k;
        ctr++;
    }
    if (unused > 0) {
        emp[0] &= (unsigned char)(0xFFu >> unused);
    }
    pslen = emlen - 2 * hl - 2;
    for (i = 0; i < pslen; i++) {
        if (emp[i] != 0) {
            return 0;
        }
    }
    if (emp[pslen] != 0x01) {
        return 0;
    }
    memset(m2, 0, 8);
    memcpy(m2 + 8, hv, hl);
    memcpy(m2 + 8 + hl, emp + pslen + 1, hl);
    pqp_x509_hash(sha384, m2, 8 + 2 * hl, h2);
    diff = 0;
    for (i = 0; i < hl; i++) {
        diff |= (unsigned)(h[i] ^ h2[i]);
    }
    return diff == 0;
}

/* Signature of c under key k. Returns 1 if valid. */
static int sig_ok(const cert_t *c, const br_x509_pkey *k)
{
    unsigned char hv[48], hr[48];
    size_t hl;

    hl = pqp_x509_hash(c->hash, c->tbs, c->tbs_len, hv);
    if (c->rsa) {
        return k->key_type == BR_KEYTYPE_RSA
            && br_rsa_i31_pkcs1_vrfy(c->sig, c->sig_len,
                   c->hash ? (const unsigned char *)BR_HASH_OID_SHA384
                           : (const unsigned char *)BR_HASH_OID_SHA256,
                   hl, &k->key.rsa, hr)
            && memcmp(hr, hv, hl) == 0;
    }
    return k->key_type == BR_KEYTYPE_EC
        && pqp_x509_ecdsa_vrfy(hv, hl, &k->key.ec, c->sig, c->sig_len);
}

int pqp_x509_verify_chain(const unsigned char *const *certs,
                          const size_t *lens, size_t n, const char *host,
                          time_t now, const br_x509_trust_anchor *tas,
                          const pqp_sha256 *pin_hashes, size_t ntas,
                          br_x509_pkey *leaf_key, size_t *path_len,
                          size_t *anchor)
{
    cert_t cur, up;
    unsigned char leaf_hash[32];
    int hashed_leaf;
    long day, sec;
    size_t i, j;
    const br_x509_trust_anchor *ta;
    size_t dummy_len, dummy_anchor;

    if (path_len == NULL) {
        path_len = &dummy_len;
    }
    if (anchor == NULL) {
        anchor = &dummy_anchor;
    }

    if (certs == NULL || lens == NULL || host == NULL || leaf_key == NULL
        || n == 0 || now < 0) {
        return X509_E_BAD;
    }
    day = (long)(now / 86400);
    sec = (long)(now % 86400);
    if (parse_cert(certs[0], lens[0], &cur, 0) != 0) {
        return X509_E_BAD;
    }
    *leaf_key = cur.key;
    if (!in_validity(&cur, day, sec)) {
        return X509_E_EXPIRED;
    }
    if (!host_ok(&cur, host)) {
        return X509_E_NAME;
    }
    /* The key signs the handshake: digitalSignature; serverAuth if EKU. */
    if ((cur.ku >= 0 && !(cur.ku & 0x80)) || cur.eku == 0) {
        return X509_E_BAD;
    }
    if (pin_hashes != NULL) {
        hashed_leaf = 0;
        for (j = 0; j < ntas; j++) {
            ta = &tas[j];
            if (!(ta->flags & BR_X509_TA_CA)) {
                if (!hashed_leaf) {
                    pqp_x509_hash(0, certs[0], lens[0], leaf_hash);
                    hashed_leaf = 1;
                }
                if (memcmp(pin_hashes[j].b, leaf_hash, 32) == 0) {
                    *path_len = 1;
                    *anchor = j;
                    return X509_OK;     /* direct trust: exact DER SHA-256 */
                }
            }
        }
    }
    for (i = 0; i < X509_MAX_CHAIN; i++) {
        for (j = 0; j < ntas; j++) {
            ta = &tas[j];
            if ((ta->flags & BR_X509_TA_CA) && ta->dn.len == cur.issuer_len
                && memcmp(ta->dn.data, cur.issuer, cur.issuer_len) == 0
                && sig_ok(&cur, &ta->pkey)) {
                *path_len = i + 1;
                *anchor = j;
                return X509_OK;
            }
        }
        if (i + 1 >= n) {
            return X509_E_UNTRUSTED;
        }
        if (parse_cert(certs[i + 1], lens[i + 1], &up, 0) != 0) {
            return X509_E_BAD;
        }
        if (up.subject_len != cur.issuer_len
            || memcmp(up.subject, cur.issuer, cur.issuer_len) != 0) {
            return X509_E_UNTRUSTED;
        }
        /* i = number of intermediates below up (the leaf does not count) */
        if (up.version != 2 || !up.ca || (up.ku >= 0 && !(up.ku & 0x04))
            || up.eku == 0 || (up.pathlen >= 0 && (long)i > up.pathlen)) {
            return X509_E_BAD;
        }
        if (!in_validity(&up, day, sec)) {
            return X509_E_EXPIRED;
        }
        if (!sig_ok(&cur, &up.key)) {
            return X509_E_UNTRUSTED;
        }
        cur = up;
    }
    return X509_E_UNTRUSTED;
}

int pqp_x509_anchor_info(const unsigned char *der, size_t len,
                     const unsigned char **dn, size_t *dn_len,
                     br_x509_pkey *key, int *is_ca)
{
    cert_t c;

    if (parse_cert(der, len, &c, 1) != 0) {
        return -1;
    }
    *dn = c.subject;
    *dn_len = c.subject_len;
    *key = c.key;
    *is_ca = c.ca;
    return 0;
}

/* id-at-commonName 2.5.4.3 */
static const unsigned char OID_CN[] = { 0x55, 0x04, 0x03 };

void pqp_x509_dn_cn(const unsigned char *dn, size_t dn_len, char *out,
                    size_t out_size)
{
    const unsigned char *p, *e, *set, *sete, *atv, *atve, *o, *v;
    size_t n, on, vn, k;

    if (out_size == 0) {
        return;
    }
    out[0] = '\0';
    p = dn;
    if (pqp_x509_der(&p, dn + dn_len, 0x30, &v, &n) != 0) {
        return;
    }
    p = v;
    e = v + n;
    while (p < e) {
        if (pqp_x509_der(&p, e, 0x31, &set, &n) != 0) {
            return;
        }
        sete = set + n;
        while (set < sete) {
            if (pqp_x509_der(&set, sete, 0x30, &atv, &n) != 0) {
                return;
            }
            atve = atv + n;
            if (pqp_x509_der(&atv, atve, 0x06, &o, &on) != 0
                || !OID_EQ(o, on, OID_CN) || atve - atv < 2) {
                continue;
            }
            /* any string type: UTF8String, PrintableString, ... */
            if (pqp_x509_der(&atv, atve, atv[0], &v, &vn) != 0) {
                return;
            }
            for (k = 0; k < vn && k + 1 < out_size; k++) {
                out[k] = (v[k] >= 0x20 && v[k] < 0x7F) ? (char)v[k] : '?';
            }
            out[k] = '\0';
            return;
        }
    }
}
