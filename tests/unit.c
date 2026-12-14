/*
 * unit.c - offline checks of the library pieces that need no server:
 * trust store, DN common names, error/alert/group names, the
 * non-blocking read path, close_notify states, and security regressions.
 * Test code only.
 */
#include "internal.h"
#include <stdio.h>
#include <string.h>

static int g_fail;

#define CHECK(c) do { if (!(c)) { printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

static int g_rd_ret;
static int g_wr_bytes;
static const unsigned char *g_stream;
static size_t g_stream_len, g_stream_off;

static int rd(void *io, unsigned char *b, size_t n)
{
    (void)io; (void)b; (void)n;
    return g_rd_ret;
}

static int rd_stream(void *io, unsigned char *b, size_t n)
{
    size_t k;

    (void)io;
    if (g_stream_off >= g_stream_len) {
        return 0;
    }
    k = g_stream_len - g_stream_off;
    if (k > n) {
        k = n;
    }
    memcpy(b, g_stream + g_stream_off, k);
    g_stream_off += k;
    return (int)k;
}

static int wr(void *io, const unsigned char *b, size_t n)
{
    (void)io; (void)b;
    g_wr_bytes += (int)n;
    return (int)n;
}

static int is_all_zero(const unsigned char *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] != 0) {
            return 0;
        }
    }
    return 1;
}

/* Build a minimal 5-byte plaintext TLS record in out, returning total bytes. */
static size_t mk_rec(unsigned char *out, unsigned char type,
                     const unsigned char *body, size_t blen)
{
    out[0] = type;
    out[1] = 3;
    out[2] = 3;
    out[3] = (unsigned char)(blen >> 8);
    out[4] = (unsigned char)blen;
    if (blen > 0) {
        memcpy(out + 5, body, blen);
    }
    return 5 + blen;
}

/* Wrap val[0..vlen-1] in a DER TLV into out; returns total bytes. */
static size_t der_tlv(unsigned char *out, unsigned char tag,
                      const unsigned char *val, size_t vlen)
{
    size_t h;

    out[0] = tag;
    if (vlen < 128) {
        out[1] = (unsigned char)vlen;
        h = 2;
    } else if (vlen < 256) {
        out[1] = 0x81;
        out[2] = (unsigned char)vlen;
        h = 3;
    } else {
        out[1] = 0x82;
        out[2] = (unsigned char)(vlen >> 8);
        out[3] = (unsigned char)vlen;
        h = 4;
    }
    if (vlen > 0) {
        memcpy(out + h, val, vlen);
    }
    return h + vlen;
}

/* Build a minimal v3 cert using given SPKI and extensions body into out. */
static size_t mk_cert(unsigned char *out,
                      const unsigned char *spki, size_t spki_len,
                      const unsigned char *exts, size_t exts_len,
                      int trailing_in_a3)
{
    /* v3, serial=1, alg=ecdsa-with-SHA256, issuer/subject CN=a, valid 2025..2035 */
    static const unsigned char hdr[] = {
        0xA0,0x03, 0x02,0x01,0x02,
        0x02,0x01,0x01,
        0x30,0x0A, 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02,
        0x30,0x0C, 0x31,0x0A, 0x30,0x08, 0x06,0x03,0x55,0x04,0x03, 0x0C,0x01,'a',
        0x30,0x1E,
            0x17,0x0D,'2','5','0','1','0','1','0','0','0','0','0','0','Z',
            0x17,0x0D,'3','5','0','1','0','1','0','0','0','0','0','0','Z',
        0x30,0x0C, 0x31,0x0A, 0x30,0x08, 0x06,0x03,0x55,0x04,0x03, 0x0C,0x01,'a'
    };
    static const unsigned char tail[] = {
        0x30,0x0A, 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x04,0x03,0x02,
        0x03,0x09, 0x00, 0x30,0x06, 0x02,0x01,0x01, 0x02,0x01,0x01
    };
    unsigned char tbs_body[1536], ext_seq[512], a3_buf[520], cert_body[1800];
    size_t n, en, an, cn;

    memcpy(tbs_body, hdr, sizeof(hdr));
    n = sizeof(hdr);
    memcpy(tbs_body + n, spki, spki_len);
    n += spki_len;
    if (exts_len > 0) {
        en = der_tlv(ext_seq, 0x30, exts, exts_len);
        if (trailing_in_a3) {
            ext_seq[en++] = 0x05;
            ext_seq[en++] = 0x00;
        }
        an = der_tlv(a3_buf, 0xA3, ext_seq, en);
        memcpy(tbs_body + n, a3_buf, an);
        n += an;
    }
    cn = der_tlv(cert_body, 0x30, tbs_body, n);
    memcpy(cert_body + cn, tail, sizeof(tail));
    cn += sizeof(tail);
    return der_tlv(out, 0x30, cert_body, cn);
}

/* Build a P-256 SPKI using the P-256 generator point. */
static size_t mk_p256_spki(unsigned char *out)
{
    static const unsigned char alg[] = {
        0x30,0x13,
        0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
        0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07
    };
    const unsigned char *gen;
    unsigned char bs[66], body[128];
    size_t glen, n;

    gen = br_ec_prime_i31.generator(BR_EC_secp256r1, &glen);
    bs[0] = 0x00;
    memcpy(bs + 1, gen, glen);
    memcpy(body, alg, sizeof(alg));
    n = sizeof(alg);
    n += der_tlv(body + n, 0x03, bs, glen + 1);
    return der_tlv(out, 0x30, body, n);
}

/* Build an RSA SPKI with modulus length mlen (odd or even) and exponent e. */
static size_t mk_rsa_spki(unsigned char *out, size_t mlen, int odd_n,
                          const unsigned char *eb, size_t elen,
                          int bad_null_param)
{
    unsigned char nbuf[520], rsabuf[600], bs[610], alg[32], body[700];
    size_t an, rn, bn, k;

    /* OID rsaEncryption + NULL (or invalid non-empty NULL) */
    alg[0] = 0x06; alg[1] = 0x09;
    alg[2] = 0x2A; alg[3] = 0x86; alg[4] = 0x48; alg[5] = 0x86;
    alg[6] = 0xF7; alg[7] = 0x0D; alg[8] = 0x01; alg[9] = 0x01; alg[10] = 0x01;
    alg[11] = 0x05;
    if (bad_null_param) {
        alg[12] = 0x01; alg[13] = 0x00;
        an = 14;
    } else {
        alg[12] = 0x00;
        an = 13;
    }
    nbuf[0] = 0x00;
    memset(nbuf + 1, 0x81, mlen);
    nbuf[mlen] = (unsigned char)(odd_n ? 0x81 : 0x80);
    rn = der_tlv(rsabuf, 0x02, nbuf, mlen + 1);
    rn += der_tlv(rsabuf + rn, 0x02, eb, elen);
    bs[0] = 0x00;
    bn = 1 + der_tlv(bs + 1, 0x30, rsabuf, rn);
    k = der_tlv(body, 0x30, alg, an);
    k += der_tlv(body + k, 0x03, bs, bn);
    return der_tlv(out, 0x30, body, k);
}

/* Build one X.509 Extension TLV (id = last byte of 2.5.29.<id>). */
static size_t mk_ext(unsigned char *out, unsigned char id, int crit,
                     const unsigned char *val, size_t vlen)
{
    unsigned char body[256];
    size_t n;

    body[0] = 0x06; body[1] = 0x03; body[2] = 0x55; body[3] = 0x1D; body[4] = id;
    n = 5;
    if (crit) {
        body[n++] = 0x01; body[n++] = 0x01; body[n++] = 0xFF;
    }
    n += der_tlv(body + n, 0x04, val, vlen);
    return der_tlv(out, 0x30, body, n);
}

static void test_x509_der(void)
{
    unsigned char spki[720], exts[384], san_val[128], san_seq[136];
    unsigned char cert1[2048], cert2[2048];
    const unsigned char *certs[1], *dn;
    size_t lens[1], spki_len, ext_len, c1_len, c2_len, dnl, sl;
    br_x509_pkey key;
    pqpipe_trust *tr;
    int is_ca;
    const time_t now = 1797120000; /* 2026-12-13 */
    static const unsigned char e65537[] = { 0x01, 0x00, 0x01 };
    static const unsigned char e1[] = { 0x01 };
    static const unsigned char e2[] = { 0x02 };
    static const unsigned char e_big[] = { 0x01, 0x00, 0x00, 0x00, 0x01 };
    static const unsigned char e_nonmin[] = { 0x00, 0x03 };
    static const unsigned char bc_ca[] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
    static const unsigned char ku_badbits[] = { 0x03, 0x02, 0x07, 0x81 };
    static const unsigned char nc_empty[] = { 0x30, 0x00 };

    spki_len = mk_p256_spki(spki);

    /* F-01: exact DER SHA-256 pinning (accept exact, reject mutated sig / forged SAN) */
    sl = der_tlv(san_val, 0x82, (const unsigned char *)"good.test", 9);
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c1_len = mk_cert(cert1, spki, spki_len, exts, ext_len, 0);

    tr = pqpipe_trust_new(0);
    CHECK(tr != NULL && pqpipe_trust_add_der(tr, cert1, c1_len) == 0);
    certs[0] = cert1; lens[0] = c1_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, tr->ta,
                                tr->pin_sha256, tr->count, &key, NULL, NULL)
          == X509_OK);
    /* Flip 1 bit in signature: same subject + key, different DER -> rejected */
    memcpy(cert2, cert1, c1_len);
    cert2[c1_len - 1] ^= 0x02;
    certs[0] = cert2; lens[0] = c1_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, tr->ta,
                                tr->pin_sha256, tr->count, &key, NULL, NULL)
          == X509_E_UNTRUSTED);
    /* Same subject + key, forged SAN evil.test -> rejected */
    sl = der_tlv(san_val, 0x82, (const unsigned char *)"evil.test", 9);
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "evil.test", now, tr->ta,
                                tr->pin_sha256, tr->count, &key, NULL, NULL)
          == X509_E_UNTRUSTED);
    pqpipe_trust_free(tr);

    /* F-09: wildcard "*.com." and "*..com" rejected */
    sl = der_tlv(san_val, 0x82, (const unsigned char *)"*.com.", 6);
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "a.com.", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_NAME);

    sl = der_tlv(san_val, 0x82, (const unsigned char *)"*..com", 6);
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "a..com", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_NAME);

    /* F-09: malformed trailing entry after matching SAN entry rejected */
    sl = der_tlv(san_val, 0x82, (const unsigned char *)"good.test", 9);
    san_val[sl++] = 0x82; /* truncated TLV after matching entry */
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_NAME);

    /* F-09: non-critical nameConstraints rejected fail-closed */
    sl = der_tlv(san_val, 0x82, (const unsigned char *)"good.test", 9);
    sl = der_tlv(san_seq, 0x30, san_val, sl);
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    ext_len += mk_ext(exts + ext_len, 30, 0, nc_empty, sizeof(nc_empty));
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_BAD);

    /* F-09: EXT_KU with nonzero unused padding bits rejected */
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    ext_len += mk_ext(exts + ext_len, 15, 1, ku_badbits, sizeof(ku_badbits));
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_BAD);

    /* F-09: trailing bytes inside [3] extensions wrapper rejected */
    ext_len = mk_ext(exts, 17, 0, san_seq, sl);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 1);
    certs[0] = cert2; lens[0] = c2_len;
    CHECK(pqp_x509_verify_chain(certs, lens, 1, "good.test", now, NULL, NULL, 0,
                                &key, NULL, NULL) == X509_E_BAD);

    /* F-03: RSA modulus & exponent bounds + non-minimal DER + non-empty NULL */
    ext_len = mk_ext(exts, 19, 1, bc_ca, sizeof(bc_ca));
    /* valid 2048-bit odd modulus, e=65537 */
    spki_len = mk_rsa_spki(spki, 256, 1, e65537, sizeof(e65537), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == 0 && is_ca == 1);
    /* 1024-bit modulus -> rejected */
    spki_len = mk_rsa_spki(spki, 128, 1, e65537, sizeof(e65537), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* even 2048-bit modulus -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 0, e65537, sizeof(e65537), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* e=1 -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 1, e1, sizeof(e1), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* e=2 -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 1, e2, sizeof(e2), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* 5-byte e -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 1, e_big, sizeof(e_big), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* non-minimal leading zero in e (00 03) -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 1, e_nonmin, sizeof(e_nonmin), 0);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
    /* non-empty ASN.1 NULL param (05 01 00) -> rejected */
    spki_len = mk_rsa_spki(spki, 256, 1, e65537, sizeof(e65537), 1);
    c2_len = mk_cert(cert2, spki, spki_len, exts, ext_len, 0);
    CHECK(pqp_x509_anchor_info(cert2, c2_len, &dn, &dnl, &key, &is_ca) == -1);
}

static unsigned char g_cap[2048];
static size_t g_cap_len;

static int wr_cap(void *io, const unsigned char *b, size_t n)
{
    (void)io;
    if (n > sizeof(g_cap) - g_cap_len) {
        return -1;
    }
    memcpy(g_cap + g_cap_len, b, n);
    g_cap_len += n;
    return (int)n;
}

static void test_aead_roundtrip(unsigned cipher)
{
    static pqpipe_conn tx, rx;
    unsigned char buf[64];
    size_t i;

    memset(&tx, 0, sizeof(tx));
    memset(&rx, 0, sizeof(rx));
    tx.wr = wr_cap; tx.state = 1; tx.wenc = 1; tx.info.cipher = cipher;
    rx.rd = rd_stream; rx.wr = wr; rx.state = 1; rx.renc = 1; rx.info.cipher = cipher;
    for (i = 0; i < 32; i++) {
        tx.wkey[i] = rx.rkey[i] = (unsigned char)(0x30 + i);
    }
    for (i = 0; i < 12; i++) {
        tx.wiv[i] = rx.riv[i] = (unsigned char)(0x80 + i);
    }
    g_cap_len = 0;
    CHECK(pqpipe_write(&tx, "hello aead!", 11) == 0);
    CHECK(pqpipe_flush(&tx) == 0);
    CHECK(g_cap_len == 5 + 11 + 1 + 16);
    g_stream = g_cap;
    g_stream_len = g_cap_len;
    g_stream_off = 0;
    CHECK(pqpipe_read(&rx, buf, sizeof(buf)) == 11);
    CHECK(memcmp(buf, "hello aead!", 11) == 0);

    /* Flip 1 bit in tag -> PQPIPE_E_MAC */
    g_cap[g_cap_len - 1] ^= 0x01;
    memset(&rx, 0, sizeof(rx));
    rx.rd = rd_stream; rx.wr = wr; rx.state = 1; rx.renc = 1; rx.info.cipher = cipher;
    memcpy(rx.rkey, tx.wkey, 32);
    memcpy(rx.riv, tx.wiv, 12);
    g_stream = g_cap;
    g_stream_len = g_cap_len;
    g_stream_off = 0;
    CHECK(pqpipe_read(&rx, buf, sizeof(buf)) == PQPIPE_E_MAC);
}

/* Build a minimal HelloRetryRequest record echoing the ClientHello SID. */
static size_t mk_hrr(unsigned char *out, const unsigned char *sid,
                     unsigned cipher, unsigned group)
{
    static const unsigned char hrr_rnd[32] = {
        0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
        0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
    };
    unsigned char body[128];
    size_t p, ext_pos;

    p = 4;
    body[p++] = 3; body[p++] = 3;
    memcpy(body + p, hrr_rnd, 32); p += 32;
    body[p++] = 32;
    memcpy(body + p, sid, 32); p += 32;
    body[p++] = (unsigned char)(cipher >> 8);
    body[p++] = (unsigned char)cipher;
    body[p++] = 0;
    ext_pos = p;
    p += 2;
    /* supported_versions = 0x0304 */
    body[p++] = 0; body[p++] = 43; body[p++] = 0; body[p++] = 2;
    body[p++] = 3; body[p++] = 4;
    if (group != 0) {
        body[p++] = 0; body[p++] = 51; body[p++] = 0; body[p++] = 2;
        body[p++] = (unsigned char)(group >> 8);
        body[p++] = (unsigned char)group;
    }
    body[ext_pos]     = (unsigned char)((p - ext_pos - 2) >> 8);
    body[ext_pos + 1] = (unsigned char)(p - ext_pos - 2);
    body[0] = 2; body[1] = 0;
    body[2] = (unsigned char)((p - 4) >> 8);
    body[3] = (unsigned char)(p - 4);
    return mk_rec(out, 22, body, p);
}

/* Capture CH1's session ID and reply with a synthetic HRR on first read. */
static unsigned g_hrr_cipher;
static unsigned g_hrr_group;
static unsigned char g_hrr_wire[256];
static int wr_hrr(void *io, const unsigned char *b, size_t n)
{
    (void)io;
    if (g_stream_len == 0 && n >= 5 + 4 + 2 + 32 + 1 + 32) {
        g_stream_len = mk_hrr(g_hrr_wire, b + 5 + 4 + 2 + 32 + 1,
                              g_hrr_cipher, g_hrr_group);
        g_stream = g_hrr_wire;
        g_stream_off = 0;
    }
    return (int)n;
}

int main(int argc, char **argv)
{
    static pqpipe_conn c;
    static unsigned char wire[2048];
    static const char *const required_cns[] = {
        "GTS Root R3", "GTS Root R4", "ISRG Root X2",
        "SSL.com TLS ECC Root CA 2022",
        "Sectigo Public Server Authentication Root E46",
        "USERTrust ECC Certification Authority"
    };
    pqpipe_trust *tr;
    char err[300], cn[64];
    size_t i, j, off, found;
    int r;

    /* trust store */
    tr = pqpipe_trust_new(1);
    CHECK(tr != NULL && pqpipe_trust_count(tr) == 22);
    found = 0;
    for (i = 0; tr != NULL && i < 22; i++) {
        pqp_x509_dn_cn(tr->ta[i].dn.data, tr->ta[i].dn.len, cn, sizeof(cn));
        CHECK(cn[0] != '\0');
        CHECK((tr->ta[i].pkey.key_type == BR_KEYTYPE_EC
               && tr->ta[i].pkey.key.ec.curve == BR_EC_secp384r1)
              || (tr->ta[i].pkey.key_type == BR_KEYTYPE_RSA
                  && tr->ta[i].pkey.key.rsa.nlen >= 256
                  && tr->ta[i].pkey.key.rsa.nlen <= 512));
        for (j = 0; j < sizeof(required_cns) / sizeof(required_cns[0]); j++) {
            if (strcmp(cn, required_cns[j]) == 0) {
                found++;
            }
        }
    }
    CHECK(found == sizeof(required_cns) / sizeof(required_cns[0]));
    pqp_x509_dn_cn(tr->ta[0].dn.data, tr->ta[0].dn.len, cn, 4);
    CHECK(strlen(cn) == 3);
    CHECK(pqpipe_trust_add_pem_file(tr, "/nonexistent/ca.pem", err, sizeof(err)) == -1);
    CHECK(strstr(err, "cannot open") != NULL);
    /* NULL/zero error buffer safety */
    CHECK(pqpipe_trust_add_pem_file(tr, "/nonexistent/ca.pem", NULL, 0) == -1);
    CHECK(pqpipe_trust_add_pem_file(NULL, "/nonexistent/ca.pem", err, sizeof(err)) == -1);
    CHECK(pqpipe_trust_add_system(NULL, err, sizeof(err)) == -1);
    CHECK(strstr(err, "cannot load system CA bundle") != NULL);
    CHECK(pqpipe_trust_add_system(NULL, NULL, 0) == -1);
    CHECK(pqpipe_trust_add_der(NULL, (const unsigned char *)"\x30\x00", 2) == -1);
    CHECK(pqpipe_trust_add_der(tr, NULL, 2) == -1);
    for (i = 1; i < (size_t)argc; i++) {        /* anchors/*.pem */
        r = pqpipe_trust_add_pem_file(tr, argv[i], err, sizeof(err));
        CHECK(r == 1);
    }
    CHECK(pqpipe_trust_count(tr) == 22 + (size_t)(argc - 1));
    CHECK(pqpipe_trust_add_der(tr, (const unsigned char *)"\x30\x00", 2) == -1);
    pqpipe_trust_free(tr);
    tr = pqpipe_trust_new(0);
    CHECK(tr != NULL && pqpipe_trust_count(tr) == 0);
    CHECK(pqpipe_trust_add_pem_file(tr, "Makefile", err, sizeof(err)) == -1);
    CHECK(strstr(err, "no usable") != NULL);
    {
        FILE *sysfp = fopen("/etc/ssl/cert.pem", "rb");
        if (sysfp == NULL) {
            sysfp = fopen("/etc/ssl/certs/ca-certificates.crt", "rb");
        }
        if (sysfp != NULL) {
            fclose(sysfp);
            CHECK(pqpipe_trust_add_system(tr, err, sizeof(err)) > 0);
            CHECK(pqpipe_trust_count(tr) > 0);
        }
    }
    /* PEM base64 strictness: data after '=', bad padding bits, embedded NUL */
    {
        static const unsigned char bad_pad[] =
            "-----BEGIN CERTIFICATE-----\nAAAA=AAAA\n-----END CERTIFICATE-----\n";
        static const unsigned char bad_bits[] =
            "-----BEGIN CERTIFICATE-----\nAB==\n-----END CERTIFICATE-----\n";
        static const unsigned char bad_nul[] =
            "-----BEGIN CERTIFICATE-----\nAA\0AA\n-----END CERTIFICATE-----\n";
        CHECK(pqp_trust_add_pem_buf(tr, bad_pad, sizeof(bad_pad) - 1) == 0);
        CHECK(pqp_trust_add_pem_buf(tr, bad_bits, sizeof(bad_bits) - 1) == 0);
        CHECK(pqp_trust_add_pem_buf(tr, bad_nul, sizeof(bad_nul) - 1) == 0);
    }
    pqpipe_trust_free(tr);
    pqpipe_trust_free(NULL);

    /* names */
    CHECK(strcmp(pqpipe_group_name(0x11EC), "X25519MLKEM768") == 0);
    CHECK(strcmp(pqpipe_group_name(0x0018), "secp384r1") == 0);
    CHECK(strcmp(pqpipe_group_name(0x001D), "x25519") == 0);
    CHECK(strcmp(pqpipe_group_name(0x0017), "secp256r1") == 0);
    CHECK(strcmp(pqpipe_group_name(0x0019), "unknown") == 0);
    CHECK(strcmp(pqpipe_cipher_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256") == 0);
    CHECK(strcmp(pqpipe_cipher_name(0x1302), "TLS_AES_256_GCM_SHA384") == 0);
    CHECK(strcmp(pqpipe_cipher_name(0x1301), "TLS_AES_128_GCM_SHA256") == 0);
    CHECK(strcmp(pqpipe_cipher_name(0x0000), "unknown") == 0);
    CHECK(strcmp(pqpipe_sig_name(0x0403), "ecdsa_secp256r1_sha256") == 0);
    CHECK(strcmp(pqpipe_sig_name(0x0503), "ecdsa_secp384r1_sha384") == 0);
    CHECK(strcmp(pqpipe_sig_name(0x0804), "rsa_pss_rsae_sha256") == 0);
    CHECK(strcmp(pqpipe_sig_name(0x0805), "rsa_pss_rsae_sha384") == 0);
    CHECK(strcmp(pqpipe_sig_name(0x0401), "unknown") == 0);
    CHECK(strcmp(pqpipe_alert_name(40), "handshake_failure") == 0);
    CHECK(strcmp(pqpipe_alert_name(200), "unknown") == 0);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_KEYTYPE), "certificate") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_EXPIRED), "expired") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_UNTRUSTED), "not trusted") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_NAME), "host name") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_ALERT - 40), "alert") != NULL);
    /* " TLS 1." on stderr means "handshake done" to CodeOSX (main.c) */
    for (r = 0; r >= PQPIPE_E_X509_NAME; r--) {
        CHECK(strstr(pqpipe_strerror(r), " TLS 1.") == NULL);
    }

    /* x509: nothing to verify, strict ECDSA DER & RSA-PSS rejection */
    {
        br_x509_pkey k;
        br_ec_public_key ecpk;
        br_rsa_public_key rsapk;
        unsigned char hv[48], rmod[256], rsig[256];
        static const unsigned char rexp[] = { 0x01, 0x00, 0x01 };
        static const unsigned char sig_r0[] = { 0x30,0x06, 0x02,0x01,0x00, 0x02,0x01,0x01 };
        static const unsigned char sig_s0[] = { 0x30,0x06, 0x02,0x01,0x01, 0x02,0x01,0x00 };
        static const unsigned char sig_neg[] = { 0x30,0x06, 0x02,0x01,0x80, 0x02,0x01,0x01 };
        static const unsigned char sig_nm[] = { 0x30,0x07, 0x02,0x02,0x00,0x01, 0x02,0x01,0x01 };
        static const unsigned char sig_tr[] = { 0x30,0x06, 0x02,0x01,0x01, 0x02,0x01,0x01, 0x00 };

        memset(hv, 0x55, sizeof(hv));
        ecpk.curve = BR_EC_secp256r1;
        ecpk.q = (unsigned char *)br_ec_prime_i31.generator(BR_EC_secp256r1, &ecpk.qlen);
        CHECK(pqp_x509_verify_chain(NULL, NULL, 0, "x", 0, NULL, NULL, 0, &k, NULL, NULL)
              == X509_E_BAD);
        CHECK(pqp_x509_ecdsa_vrfy(hv, 32, &ecpk, sig_r0, sizeof(sig_r0)) == 0);
        CHECK(pqp_x509_ecdsa_vrfy(hv, 32, &ecpk, sig_s0, sizeof(sig_s0)) == 0);
        CHECK(pqp_x509_ecdsa_vrfy(hv, 32, &ecpk, sig_neg, sizeof(sig_neg)) == 0);
        CHECK(pqp_x509_ecdsa_vrfy(hv, 32, &ecpk, sig_nm, sizeof(sig_nm)) == 0);
        CHECK(pqp_x509_ecdsa_vrfy(hv, 32, &ecpk, sig_tr, sizeof(sig_tr)) == 0);

        memset(rmod, 0x81, sizeof(rmod));
        memset(rsig, 0x00, sizeof(rsig));
        rsapk.n = rmod; rsapk.nlen = sizeof(rmod);
        rsapk.e = (unsigned char *)rexp; rsapk.elen = sizeof(rexp);
        CHECK(pqp_x509_rsapss_vrfy(0, NULL, 32, &rsapk, rsig, sizeof(rsig)) == 0);
        CHECK(pqp_x509_rsapss_vrfy(0, hv, 48, &rsapk, rsig, sizeof(rsig)) == 0);
        CHECK(pqp_x509_rsapss_vrfy(1, hv, 32, &rsapk, rsig, sizeof(rsig)) == 0);
        CHECK(pqp_x509_rsapss_vrfy(0, hv, 32, &rsapk, rsig, 128) == 0);
        CHECK(pqp_x509_rsapss_vrfy(0, hv, 32, &rsapk, rsig, sizeof(rsig)) == 0);
        CHECK(pqp_x509_rsapss_vrfy(1, hv, 48, &rsapk, rsig, sizeof(rsig)) == 0);
    }
    test_x509_der();

    /* AEAD record round-trip and MAC verification for all 3 suites */
    test_aead_roundtrip(PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256);
    test_aead_roundtrip(PQPIPE_CIPHER_AES_256_GCM_SHA384);
    test_aead_roundtrip(PQPIPE_CIPHER_AES_128_GCM_SHA256);

    /* NULL argument checks */
    CHECK(pqpipe_handshake(NULL, "x", rd, wr, NULL, NULL, 0) == PQPIPE_E_IO);
    CHECK(pqpipe_handshake(&c, NULL, rd, wr, NULL, NULL, 0) == PQPIPE_E_IO);
    CHECK(pqpipe_handshake(&c, "x", NULL, wr, NULL, NULL, 0) == PQPIPE_E_IO);
    CHECK(pqpipe_handshake_opts(&c, "x", rd, wr, NULL, NULL, 0, 2u) == PQPIPE_E_PROTO);
    CHECK(pqpipe_write(NULL, "x", 1) == PQPIPE_E_IO);
    CHECK(pqpipe_flush(NULL) == PQPIPE_E_IO);
    CHECK(pqpipe_read(NULL, err, sizeof(err)) == PQPIPE_E_IO);
    CHECK(pqpipe_close_notify(NULL) == PQPIPE_E_IO);
    CHECK(pqpipe_idle(NULL) == 0 && pqpipe_pending(NULL) == 0);
    pqpipe_zero(NULL);

    /* close_notify / write before the handshake */
    memset(&c, 0, sizeof(c));
    CHECK(pqpipe_close_notify(&c) == PQPIPE_E_IO);
    CHECK(pqpipe_write(&c, "x", 1) == PQPIPE_E_IO);
    CHECK(pqpipe_flush(&c) == PQPIPE_E_IO);
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_IO);

    /* open connection (plaintext records: keys not installed) */
    memset(&c, 0, sizeof(c));
    c.rd = rd;
    c.wr = wr;
    c.state = 1;
    memset(c.rkey, 0xAA, sizeof(c.rkey));
    memset(c.wkey, 0xBB, sizeof(c.wkey));
    g_rd_ret = PQPIPE_WOULDBLOCK;
    CHECK(pqpipe_read(&c, err, 0) == PQPIPE_E_WANT);   /* len=0 is not EOF */
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_WANT);
    CHECK(c.state == 1 && pqpipe_pending(&c) == 0);
    CHECK(pqpipe_write(&c, "hello", 5) == 0 && c.out_len == 5);
    g_wr_bytes = 0;
    CHECK(pqpipe_close_notify(&c) == 0);
    CHECK(g_wr_bytes == 5 + 5 + 5 + 2);         /* data record + alert record */
    CHECK(c.wclosed == 1);
    CHECK(is_all_zero(c.wkey, sizeof(c.wkey))); /* write keys wiped on close */
    CHECK(pqpipe_close_notify(&c) == 0);        /* idempotent */
    CHECK(pqpipe_write(&c, "x", 1) == PQPIPE_E_IO);
    g_rd_ret = 0;
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_EOF);
    CHECK(c.state == 3);
    CHECK(is_all_zero(c.rkey, sizeof(c.rkey))); /* read keys wiped on fail */

    /* pqpipe_zero wipes connection secrets */
    memset(c.rsec, 0xCC, sizeof(c.rsec));
    memset(c.wsec, 0xDD, sizeof(c.wsec));
    pqpipe_zero(&c);
    CHECK(is_all_zero(c.rsec, sizeof(c.rsec)) && is_all_zero(c.wsec, sizeof(c.wsec)));

    /* half-close: peer sends close_notify first -> write side stays open */
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    memset(c.rkey, 0x11, sizeof(c.rkey));
    {
        unsigned char cn_alert[2] = { 1, 0 };
        g_stream_len = mk_rec(wire, 21, cn_alert, 2);
        g_stream = wire;
        g_stream_off = 0;
        CHECK(pqpipe_read(&c, err, sizeof(err)) == 0);
        CHECK(c.state == 2 && is_all_zero(c.rkey, sizeof(c.rkey)));
        CHECK(pqpipe_write(&c, "bye", 3) == 0 && pqpipe_flush(&c) == 0);
        CHECK(pqpipe_close_notify(&c) == 0);
    }

    /* close_notify with fatal level (2) or bad level (99) is rejected */
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    {
        unsigned char bad_cn[2] = { 2, 0 };
        g_stream_len = mk_rec(wire, 21, bad_cn, 2);
        g_stream = wire;
        g_stream_off = 0;
        CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_ALERT);
    }
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    {
        unsigned char bad_lvl[2] = { 99, 10 };
        g_stream_len = mk_rec(wire, 21, bad_lvl, 2);
        g_stream = wire;
        g_stream_off = 0;
        CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_PROTO);
    }

    /* post-handshake interleaving rejected (partial NST followed by CT_APP) */
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    {
        unsigned char partial_nst[4] = { 4, 0, 0, 10 };
        unsigned char app_byte[1] = { 'A' };
        off = 0;
        off += mk_rec(wire + off, 22, partial_nst, 4);
        off += mk_rec(wire + off, 23, app_byte, 1);
        g_stream = wire;
        g_stream_len = off;
        g_stream_off = 0;
        CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_PROTO);
    }

    /* empty CT_APP flood (> 32 consecutive) rejected */
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    off = 0;
    for (i = 0; i < 40; i++) {
        off += mk_rec(wire + off, 23, NULL, 0);
    }
    g_stream = wire;
    g_stream_len = off;
    g_stream_off = 0;
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_PROTO);

    /* NewSessionTicket flood (> 32 consecutive) rejected */
    memset(&c, 0, sizeof(c));
    c.rd = rd_stream;
    c.wr = wr;
    c.state = 1;
    {
        unsigned char nst[5] = { 4, 0, 0, 1, 0 };
        off = 0;
        for (i = 0; i < 40; i++) {
            off += mk_rec(wire + off, 22, nst, 5);
        }
        g_stream = wire;
        g_stream_len = off;
        g_stream_off = 0;
        CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_PROTO);
    }

    /* sequence number saturation rejected (no 64-bit nonce wrap) */
    memset(&c, 0, sizeof(c));
    c.rd = rd;
    c.wr = wr;
    c.state = 1;
    c.wenc = 1;
    c.wseq[0] = 0xFFFFFFFFUL;
    c.wseq[1] = 0xFFFFFFFFUL;
    CHECK(pqpipe_write(&c, "x", 1) == 0);
    CHECK(pqpipe_flush(&c) == PQPIPE_E_PROTO);

    /* handshake clears stale pqpipe_conn state and refuses bad legacy_version */
    tr = pqpipe_trust_new(1);
    memset(&c, 0x5A, sizeof(c));
    g_rd_ret = PQPIPE_WOULDBLOCK;
    CHECK(pqpipe_handshake(&c, "example.com", rd, wr, NULL, tr, 0) == PQPIPE_E_IO);
    CHECK(c.state == 3 && c.wenc == 0 && c.renc == 0);

    /* ServerHello with legacy_version != 0x0303 refused immediately (PQPIPE_E_ALGO) */
    {
        unsigned char sh[44];
        memset(sh, 0, sizeof(sh));
        sh[0] = 2;              /* ServerHello */
        sh[3] = 40;             /* body len */
        sh[4] = 3; sh[5] = 2;   /* wrong legacy_version 0x0302 */
        g_stream_len = mk_rec(wire, 22, sh, sizeof(sh));
        g_stream = wire;
        g_stream_off = 0;
        CHECK(pqpipe_handshake(&c, "example.com", rd_stream, wr, NULL, tr, 0)
              == PQPIPE_E_ALGO);
    }

    /* HRR validation: no-op HRR, already-sent group, strict refusal of x25519/p256 */
    g_hrr_cipher = PQPIPE_CIPHER_AES_256_GCM_SHA384;
    g_hrr_group = 0;            /* no key_share and no cookie -> PQPIPE_E_PROTO */
    g_stream_len = 0;
    CHECK(pqpipe_handshake_opts(&c, "example.com", rd_stream, wr_hrr, NULL, tr, 0, 0u)
          == PQPIPE_E_PROTO);
    g_hrr_group = PQPIPE_GROUP_X25519MLKEM768;  /* already sent in CH1 */
    g_stream_len = 0;
    CHECK(pqpipe_handshake_opts(&c, "example.com", rd_stream, wr_hrr, NULL, tr, 0, 0u)
          == PQPIPE_E_PROTO);
    g_hrr_group = PQPIPE_GROUP_X25519;          /* refused under strict groups */
    g_stream_len = 0;
    CHECK(pqpipe_handshake_opts(&c, "example.com", rd_stream, wr_hrr, NULL, tr, 0,
                                PQPIPE_F_STRICT_GROUPS) == PQPIPE_E_ALGO);
    g_hrr_group = PQPIPE_GROUP_SECP256R1;       /* refused under strict groups */
    g_stream_len = 0;
    CHECK(pqpipe_handshake_opts(&c, "example.com", rd_stream, wr_hrr, NULL, tr, 0,
                                PQPIPE_F_STRICT_GROUPS) == PQPIPE_E_ALGO);
    pqpipe_trust_free(tr);

    printf("unit: %s (%d failure%s)\n", g_fail ? "FAIL" : "ok", g_fail,
           g_fail == 1 ? "" : "s");
    return g_fail != 0;
}
