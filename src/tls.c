/*
 * tls.c - compact general-purpose TLS 1.3 client (see pqpipe.h)
 *
 * TLS 1.3 with ChaCha20-Poly1305 (preferred), AES-256-GCM-SHA384 and
 * AES-128-GCM-SHA256, and post-quantum hybrid key exchange:
 * X25519MLKEM768 (0x11EC) key share in the initial ClientHello, with
 * HelloRetryRequest fallback to secp384r1, x25519 or secp256r1 (or
 * secp384r1 only with PQPIPE_F_STRICT_GROUPS). Server authentication
 * supports ECDSA P-256/P-384 and RSA-PSS (SHA-256/SHA-384).
 *
 * Cryptographic primitives are BearSSL's (ChaCha20, Poly1305, AES-GCM,
 * SHA-2, HMAC, X25519, P-384/P-256 i31, ECDSA, RSA) and mlkem-native's
 * (ML-KEM-768); this layer only does protocol framing, the key schedule
 * and certificate path logic (x509.c).
 *
 * C89. Compatible with Mac OS X 10.0+.
 */

#include "internal.h"
#include "mlkem768.h"

#include <errno.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif

#define CT_CCS   20
#define CT_ALERT 21
#define CT_HS    22
#define CT_APP   23

#define MAX_HANDSHAKE_CCS 2u            /* dummy middlebox CCS bound */
#define MAX_CTRL_RECS     32u           /* max consecutive non-data records */

/* X25519 implementation (BearSSL): i31 (default), m15 or m31 */
#ifndef PQPIPE_X25519
#define PQPIPE_X25519 br_ec_c25519_i31
#endif

#define HYB_CSHARE   (MLKEM768_PK + 32) /* ML-KEM ek || X25519 public */
#define HYB_SSHARE   (MLKEM768_CT + 32) /* ML-KEM ct || X25519 public */
#define P384_SHARE   97
#define P256_SHARE   65
#define X25519_SHARE 32

/* Random bytes drawn per handshake */
#define R_CR     0                  /* client random */
#define R_SID    32                 /* compat-mode session id */
#define R_MLKEM  64                 /* keypair coins d || z */
#define R_X25519 128                /* X25519 scalar for CH1 hybrid */
#define R_HRR    160                /* scalar for HRR fallback (up to 48 B) */
#define R_LEN    208

static const unsigned char NOCTX[1] = { 0 };

/* Fault injection for tests only (tests/tlsprobe.c); compiled out otherwise. */
#ifdef PQPIPE_TEST_HOOK
int pqp_test_fault = 0;
const char *pqp_test_verify_name = NULL;    /* SNI stays host */
#define FAULT(n) (pqp_test_fault == (n))
#else
#define FAULT(n) 0
#endif

/*
 * Fuzz build only (PQPIPE_FUZZ): fixed randomness and a null cipher, and
 * signature / Finished / key exchange / certificate failures do not stop
 * the handshake, so the fuzzer reaches every parser. Never set in a
 * release build.
 */
#ifdef PQPIPE_FUZZ
#define FUZZING 1
#else
#define FUZZING 0
#endif

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

typedef struct {
    const unsigned char *p, *e;
} cur_t;

typedef struct {
    br_sha256_context s256;
    br_sha384_context s384;
} th_t;

void pqp_zero(void *p, size_t n)
{
    volatile unsigned char *v;

    v = (volatile unsigned char *)p;
    while (n-- > 0) {
        *v++ = 0;
    }
}

void pqpipe_zero(pqpipe_conn *c)
{
    if (c != NULL) {
        pqp_zero(c, sizeof(*c));
    }
}

/* Big-endian integer of nb (1..3) bytes; -1 if truncated. */
static long get(cur_t *c, int nb)
{
    long v;

    if (c->e - c->p < nb) {
        c->p = c->e;
        return -1;
    }
    v = 0;
    while (nb-- > 0) {
        v = (v << 8) | *c->p++;
    }
    return v;
}

/* Pointer to the next n bytes, or NULL if truncated. */
static const unsigned char *take(cur_t *c, long n)
{
    const unsigned char *q;

    if (n < 0 || c->e - c->p < n) {
        c->p = c->e;
        return NULL;
    }
    q = c->p;
    c->p += n;
    return q;
}

static int ct_eq(const unsigned char *a, const unsigned char *b, size_t n)
{
    volatile unsigned d;

    d = 0;
    while (n-- > 0) {
        d |= (unsigned)(*a++ ^ *b++);
    }
    return d == 0;
}

static void th_init(th_t *th)
{
    br_sha256_init(&th->s256);
    br_sha384_init(&th->s384);
}

static void th_reset(th_t *th, int h384)
{
    if (h384) {
        br_sha384_init(&th->s384);
    } else {
        br_sha256_init(&th->s256);
    }
}

static void th_update(th_t *th, int h384, const void *data, size_t len)
{
    if (h384 <= 0) {
        br_sha256_update(&th->s256, data, len);
    }
    if (h384 != 0) {
        br_sha384_update(&th->s384, data, len);
    }
}

static void th_out(const th_t *th, int h384, unsigned char *out)
{
    if (h384) {
        br_sha384_out(&th->s384, out);
    } else {
        br_sha256_out(&th->s256, out);
    }
}

static void hmac_h(int h384, unsigned char *out, const unsigned char *key,
                   size_t klen, const unsigned char *data, size_t dlen)
{
    br_hmac_key_context kc;
    br_hmac_context hc;

    br_hmac_key_init(&kc, h384 ? &br_sha384_vtable : &br_sha256_vtable,
                     key, klen);
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, data, dlen);
    br_hmac_out(&hc, out);
    pqp_zero(&kc, sizeof(kc));
    pqp_zero(&hc, sizeof(hc));
}

static int get_random(unsigned char *buf, size_t len)
{
    int fd, flags;
    ssize_t n;

    if (FUZZING) {
        memset(buf, 0x42, len);
        return 0;
    }
#if defined(__linux__) && defined(SYS_getrandom)
    while (len > 0) {
        n = (ssize_t)syscall(SYS_getrandom, buf, len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == ENOSYS) {
                break;              /* fall back to /dev/urandom */
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    if (len == 0) {
        return 0;
    }
#endif
    flags = O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    do {
        fd = open("/dev/urandom", flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        return -1;
    }
    while (len > 0) {
        n = read(fd, buf, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            close(fd);
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    close(fd);
    return 0;
}

static void seq_nonce(unsigned char *nonce, const unsigned char *iv,
                      const unsigned long *seq)
{
    int i;

    memcpy(nonce, iv, 12);
    for (i = 0; i < 4; i++) {
        nonce[4 + i] ^= (unsigned char)(seq[0] >> (24 - 8 * i));
        nonce[8 + i] ^= (unsigned char)(seq[1] >> (24 - 8 * i));
    }
}

static int seq_full(const unsigned long *seq)
{
    return seq[0] == 0xFFFFFFFFUL && seq[1] == 0xFFFFFFFFUL;
}

static void seq_inc(unsigned long *seq)
{
    seq[1] = (seq[1] + 1) & 0xFFFFFFFFUL;
    if (seq[1] == 0) {
        seq[0] = (seq[0] + 1) & 0xFFFFFFFFUL;
    }
}

static unsigned char *put16(unsigned char *p, unsigned v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
    return p + 2;
}

/* ------------------------------------------------------------------ */
/* Record layer                                                        */
/* ------------------------------------------------------------------ */

static int write_all(pqpipe_conn *t, const unsigned char *p, size_t n)
{
    int r;

    while (n > 0) {
        r = t->wr(t->io, p, n);
        if (r <= 0 || (size_t)r > n) {
            return PQPIPE_E_IO;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

static void aead_run(unsigned cipher, const unsigned char *key,
                     const unsigned char *nonce, unsigned char *data,
                     size_t len, const unsigned char *aad, size_t aad_len,
                     unsigned char *tag, int encrypt)
{
    br_aes_ct_ctr_keys ak;
    br_gcm_context gc;

    if (cipher == PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256) {
        br_poly1305_ctmul_run(key, nonce, data, len, aad, aad_len, tag,
                              br_chacha20_ct_run, encrypt);
        return;
    }
    br_aes_ct_ctr_init(&ak, key,
                       cipher == PQPIPE_CIPHER_AES_128_GCM_SHA256 ? 16 : 32);
    br_gcm_init(&gc, &ak.vtable, br_ghash_ctmul32);
    br_gcm_reset(&gc, nonce, 12);
    br_gcm_aad_inject(&gc, aad, aad_len);
    br_gcm_flip(&gc);
    br_gcm_run(&gc, encrypt, data, len);
    br_gcm_get_tag(&gc, tag);
    pqp_zero(&gc, sizeof(gc));
    pqp_zero(&ak, sizeof(ak));
}

/* Seal out[5 .. 5 + out_len) as one record and send it. */
static int seal(pqpipe_conn *t, int type)
{
    unsigned char *p;
    unsigned char nonce[12];
    size_t n;

    p = t->out + 5;
    n = t->out_len;
    t->out_len = 0;
    if (t->wenc) {
        if (seq_full(t->wseq)) {
            return PQPIPE_E_PROTO;  /* RFC 8446 5.3: sequence must not wrap */
        }
        p[n++] = (unsigned char)type;   /* TLSInnerPlaintext, no padding */
        type = CT_APP;
        t->out[0] = CT_APP;
        t->out[1] = 3;
        t->out[2] = 3;
        put16(t->out + 3, (unsigned)(n + 16));
        seq_nonce(nonce, t->wiv, t->wseq);
        if (!FUZZING) {
            aead_run(t->info.cipher, t->wkey, nonce, p, n, t->out, 5,
                     p + n, 1);
        }
        pqp_zero(nonce, sizeof(nonce));
        seq_inc(t->wseq);
        n += 16;
    }
    t->out[0] = (unsigned char)type;
    t->out[1] = 3;
    t->out[2] = 3;
    put16(t->out + 3, (unsigned)n);
    return write_all(t, t->out, 5 + n);
}

/*
 * Next record, decrypted in place. Returns its content type with the
 * plaintext in *b / *n, or a PQPIPE_E_* code.
 */
static int rec_next(pqpipe_conn *t, unsigned char **b, size_t *n)
{
    size_t rl, avail;
    int r, type;
    unsigned char *p;
    unsigned char nonce[12], tag[16];

    if (t->rec_len > 0) {
        t->in_len -= t->rec_len;
        memmove(t->in, t->in + t->rec_len, t->in_len);
        t->rec_len = 0;
    }
    for (;;) {
        if (t->in_len >= 5) {
            rl = ((size_t)t->in[3] << 8) | t->in[4];
            if (t->in[1] != 3 || rl > PQPIPE_REC_MAX) {
                return PQPIPE_E_PROTO;
            }
            if (t->in_len >= 5 + rl) {
                break;
            }
        }
        avail = sizeof(t->in) - t->in_len;
        r = t->rd(t->io, t->in + t->in_len, avail);
        if (r == PQPIPE_WOULDBLOCK && t->state == 1) {
            return PQPIPE_E_WANT;   /* in[] keeps what has arrived */
        }
        if (r <= 0) {
            return r == 0 ? PQPIPE_E_EOF : PQPIPE_E_IO;
        }
        if ((size_t)r > avail) {
            return PQPIPE_E_IO;
        }
        t->in_len += (size_t)r;
    }
    t->rec_len = 5 + rl;
    type = t->in[0];
    p = t->in + 5;
    if (t->renc && type != CT_CCS) {
        if (type != CT_APP || rl < 17 || seq_full(t->rseq)) {
            return PQPIPE_E_PROTO;
        }
        rl -= 16;
        seq_nonce(nonce, t->riv, t->rseq);
        if (!FUZZING) {
            aead_run(t->info.cipher, t->rkey, nonce, p, rl, t->in, 5, tag, 0);
            r = ct_eq(tag, p + rl, 16);
            pqp_zero(nonce, sizeof(nonce));
            pqp_zero(tag, sizeof(tag));
            if (!r) {
                return PQPIPE_E_MAC;
            }
        } else {
            pqp_zero(nonce, sizeof(nonce));
        }
        seq_inc(t->rseq);
        while (rl > 0 && p[rl - 1] == 0) {
            rl--;
        }
        if (rl == 0) {
            return PQPIPE_E_PROTO;
        }
        type = p[--rl];
        if (type == CT_CCS) {
            return PQPIPE_E_PROTO;  /* RFC 8446 5: no protected CCS */
        }
    }
    if (rl > 16384) {
        return PQPIPE_E_PROTO;
    }
    *b = p;
    *n = rl;
    return type;
}

static int alert_err(const unsigned char *b, size_t n)
{
    if (n != 2 || (b[0] != 1 && b[0] != 2)) {
        return PQPIPE_E_PROTO;
    }
    return PQPIPE_E_ALERT - b[1];
}

/* Append handshake bytes to hs[]. */
static int hs_add(pqpipe_conn *t, const unsigned char *b, size_t n)
{
    if (n == 0 || n > PQPIPE_HS_MAX - t->hs_len) {
        return PQPIPE_E_PROTO;
    }
    memcpy(t->hs + t->hs_len, b, n);
    t->hs_len += n;
    return 0;
}

/* Total length of the complete message at hs[0], or 0 if incomplete. */
static size_t hs_ready(const pqpipe_conn *t)
{
    size_t ml;

    if (t->hs_len < 4) {
        return 0;
    }
    ml = 4 + (((size_t)t->hs[1] << 16) | ((size_t)t->hs[2] << 8) | t->hs[3]);
    return t->hs_len >= ml ? ml : 0;
}

/*
 * Next handshake message (whole, header included) at hs[0]; returns its
 * type with the total length in *n. ccs_left: remaining dummy unencrypted
 * ChangeCipherSpec records permitted (middlebox compatibility mode).
 */
static int hs_next(pqpipe_conn *t, size_t *n, unsigned *ccs_left)
{
    unsigned char *b;
    size_t bn;
    int type, r;

    for (;;) {
        *n = hs_ready(t);
        if (*n > 0) {
            return t->hs[0];
        }
        if (t->hs_len >= 4 && t->hs[1] != 0) {
            return PQPIPE_E_PROTO;     /* > 64 KB: larger than hs[] anyway */
        }
        type = rec_next(t, &b, &bn);
        if (type == CT_HS) {
            r = hs_add(t, b, bn);
            if (r != 0) {
                return r;
            }
        } else if (type == CT_CCS && *ccs_left > 0 && bn == 1 && b[0] == 1) {
            (*ccs_left)--;
        } else {
            return type < 0 ? type : type == CT_ALERT ? alert_err(b, bn)
                                                      : PQPIPE_E_PROTO;
        }
    }
}

static void hs_drop(pqpipe_conn *t, size_t n)
{
    t->hs_len -= n;
    memmove(t->hs, t->hs + n, t->hs_len);
}

static void wipe_conn_keys(pqpipe_conn *t)
{
    pqp_zero(t->rkey, sizeof(t->rkey));
    pqp_zero(t->riv, sizeof(t->riv));
    pqp_zero(t->wkey, sizeof(t->wkey));
    pqp_zero(t->wiv, sizeof(t->wiv));
    pqp_zero(t->rsec, sizeof(t->rsec));
    pqp_zero(t->wsec, sizeof(t->wsec));
}

static int fail(pqpipe_conn *t, int err)
{
    unsigned char d;

    if (t->state == 3) {
        return t->err;
    }
    t->state = 3;
    t->err = err;
    /*
     * Best-effort fatal alert (none for I/O failures or peer alerts, and
     * nothing after our close_notify).
     */
    if (err != PQPIPE_E_IO && err != PQPIPE_E_EOF && err > PQPIPE_E_ALERT
        && !t->wclosed && t->wr != NULL) {
        switch (err) {
        case PQPIPE_E_MAC:                 d = 20; break; /* bad_record_mac */
        case PQPIPE_E_PROTO:               d = 10; break; /* unexpected_message */
        case PQPIPE_E_SIG:
        case PQPIPE_E_FINISHED:            d = 51; break; /* decrypt_error */
        case PQPIPE_E_X509 + X509_E_UNTRUSTED: d = 48; break; /* unknown_ca */
        case PQPIPE_E_X509 + X509_E_EXPIRED:   d = 45; break; /* certificate_expired */
        case PQPIPE_E_X509 + X509_E_NAME:
        case PQPIPE_E_X509 + X509_E_BAD:   d = 42; break; /* bad_certificate */
        default:                           d = 40; break; /* handshake_failure */
        }
        t->out[5] = 2;
        t->out[6] = d;
        t->out_len = 2;
        seal(t, CT_ALERT);
    }
    wipe_conn_keys(t);
    return err;
}

/* ------------------------------------------------------------------ */
/* Key schedule                                                        */
/* ------------------------------------------------------------------ */

/* HKDF-Expand-Label(secret, label, ctx, outlen) for outlen <= hl. */
static void expand(int h384, unsigned char *out, size_t outlen,
                   const unsigned char *secret, const char *label,
                   const unsigned char *ctx, size_t ctxlen)
{
    unsigned char info[2 + 1 + 6 + 12 + 1 + 48 + 1];
    unsigned char t1[48];
    size_t ll, hl;

    hl = h384 ? 48 : 32;
    ll = strlen(label);
    info[0] = 0;
    info[1] = (unsigned char)outlen;
    info[2] = (unsigned char)(6 + ll);
    memcpy(info + 3, "tls13 ", 6);
    memcpy(info + 9, label, ll);
    info[9 + ll] = (unsigned char)ctxlen;
    memcpy(info + 10 + ll, ctx, ctxlen);
    info[10 + ll + ctxlen] = 1;
    hmac_h(h384, t1, secret, hl, info, 11 + ll + ctxlen);
    memcpy(out, t1, outlen);
    pqp_zero(t1, sizeof(t1));
    pqp_zero(info, sizeof(info));
}

/* Install traffic keys from secret for reading (w = 0) or writing (w = 1). */
static void set_keys(pqpipe_conn *t, int w, const unsigned char *secret)
{
    int h384;
    size_t hl, kl;

    h384 = t->info.cipher == PQPIPE_CIPHER_AES_256_GCM_SHA384;
    hl = h384 ? 48 : 32;
    kl = t->info.cipher == PQPIPE_CIPHER_AES_128_GCM_SHA256 ? 16 : 32;
    if (w) {
        memmove(t->wsec, secret, hl);
        expand(h384, t->wkey, kl, t->wsec, "key", NOCTX, 0);
        expand(h384, t->wiv, 12, t->wsec, "iv", NOCTX, 0);
        t->wseq[0] = t->wseq[1] = 0;
        t->wenc = 1;
    } else {
        memmove(t->rsec, secret, hl);
        expand(h384, t->rkey, kl, t->rsec, "key", NOCTX, 0);
        expand(h384, t->riv, 12, t->rsec, "iv", NOCTX, 0);
        t->rseq[0] = t->rseq[1] = 0;
        t->renc = 1;
    }
}

/* SHA-256("HelloRetryRequest"), the special ServerHello.random */
static const unsigned char HRR_RANDOM[32] = {
    0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
    0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C
};

/* ------------------------------------------------------------------ */
/* Certificates and signatures                                         */
/* ------------------------------------------------------------------ */

/* Certificate message body after the request context -> verified chain. */
static int do_certs(pqpipe_conn *t, cur_t *c, const char *host, time_t now,
                    const br_x509_trust_anchor *tas,
                    const pqp_sha256 *pin_hashes, size_t ntas,
                    br_x509_pkey *leaf, unsigned char *kbuf)
{
    const unsigned char *certs[X509_MAX_CHAIN];
    size_t lens[X509_MAX_CHAIN];
    const unsigned char *v;
    size_t nc, sent, path, anchor;
    unsigned char b0;
    unsigned msb;
    long l;
    int r;

    if (get(c, 3) != c->e - c->p) {
        return PQPIPE_E_PROTO;
    }
    nc = 0;
    sent = 0;
    while (c->p < c->e) {
        l = get(c, 3);
        v = take(c, l);
        /* No cert extensions were offered in ClientHello (RFC 8446 4.4.2). */
        if (v == NULL || l == 0 || get(c, 2) != 0) {
            return PQPIPE_E_PROTO;
        }
        sent++;
        if (nc < X509_MAX_CHAIN) {
            certs[nc] = v;
            lens[nc] = (size_t)l;
            nc++;
        }
    }
    if (nc == 0) {
        return PQPIPE_E_X509 + X509_E_BAD;
    }
#ifdef PQPIPE_TEST_HOOK
    if (pqp_test_verify_name != NULL) {
        host = pqp_test_verify_name;
    }
#endif
    path = 0;
    anchor = 0;
    r = pqp_x509_verify_chain(certs, lens, nc, host, now, tas, pin_hashes,
                              ntas, leaf, &path, &anchor);
    if (r != X509_OK && FUZZING) {
        memset(leaf, 0, sizeof(*leaf));
        leaf->key_type = BR_KEYTYPE_EC;
        leaf->key.ec.curve = BR_EC_secp256r1;
        leaf->key.ec.q = (unsigned char *)br_ec_prime_i31.generator(
                             BR_EC_secp256r1, &leaf->key.ec.qlen);
        r = X509_OK;
        ntas = 0;
    }
    if (r != X509_OK) {
        return PQPIPE_E_X509 + r;
    }
    t->info.chain_len = (unsigned)sent;
    t->info.path_len = (unsigned)path;
    if (anchor < ntas) {
        pqp_x509_dn_cn(tas[anchor].dn.data, tas[anchor].dn.len,
                       t->info.anchor_cn, sizeof(t->info.anchor_cn));
    }
    /* Keep the leaf public key: hs[] is reused for the next message. */
    if (leaf->key_type == BR_KEYTYPE_EC) {
        t->info.leaf_bits = leaf->key.ec.curve == BR_EC_secp384r1 ? 384 : 256;
        memcpy(kbuf, leaf->key.ec.q, leaf->key.ec.qlen);
        leaf->key.ec.q = kbuf;
    } else if (leaf->key_type == BR_KEYTYPE_RSA) {
        if (leaf->key.rsa.nlen > 512 || leaf->key.rsa.elen > 4) {
            return PQPIPE_E_KEYTYPE;
        }
        b0 = leaf->key.rsa.n[0];
        msb = 0;
        while (b0 != 0) {
            msb++;
            b0 >>= 1;
        }
        t->info.leaf_bits = (unsigned)((leaf->key.rsa.nlen - 1) * 8 + msb);
        memcpy(kbuf, leaf->key.rsa.n, leaf->key.rsa.nlen);
        leaf->key.rsa.n = kbuf;
        memcpy(kbuf + leaf->key.rsa.nlen, leaf->key.rsa.e, leaf->key.rsa.elen);
        leaf->key.rsa.e = kbuf + leaf->key.rsa.nlen;
    } else {
        return PQPIPE_E_KEYTYPE;
    }
    return 0;
}

/* CertificateVerify: ECDSA P-256/P-384 or RSA-PSS (SHA-256/SHA-384). */
static int check_sig(unsigned scheme, const br_x509_pkey *k,
                     const unsigned char *data, size_t dlen,
                     const unsigned char *sig, size_t slen)
{
    unsigned char hv[48];
    size_t hl;
    int h384;

    if (scheme == 0x0403 || scheme == 0x0503) {
        h384 = scheme == 0x0503;
        if (k->key_type != BR_KEYTYPE_EC
            || (k->key.ec.curve == BR_EC_secp384r1) != h384) {
            return PQPIPE_E_ALGO;      /* TLS 1.3 ties the curve to the hash */
        }
        hl = pqp_x509_hash(h384, data, dlen, hv);
        return pqp_x509_ecdsa_vrfy(hv, hl, &k->key.ec, sig, slen)
             ? 0 : PQPIPE_E_SIG;
    }
    if (scheme == 0x0804 || scheme == 0x0805) {
        h384 = scheme == 0x0805;
        if (k->key_type != BR_KEYTYPE_RSA) {
            return PQPIPE_E_ALGO;
        }
        hl = pqp_x509_hash(h384, data, dlen, hv);
        return pqp_x509_rsapss_vrfy(h384, hv, hl, &k->key.rsa, sig, slen)
             ? 0 : PQPIPE_E_SIG;
    }
    return PQPIPE_E_ALGO;
}

/* ------------------------------------------------------------------ */
/* Handshake                                                           */
/* ------------------------------------------------------------------ */

static const unsigned char CH_GROUPS_ALL[] = {
    0x00,0x0a, 0x00,0x0a, 0x00,0x08, 0x11,0xec, 0x00,0x18, 0x00,0x1d, 0x00,0x17
};

static const unsigned char CH_GROUPS_STRICT[] = {
    0x00,0x0a, 0x00,0x06, 0x00,0x04, 0x11,0xec, 0x00,0x18
};

/* ClientHello extensions after supported_groups, before key_share / cookie. */
static const unsigned char CH_EXT[] = {
    0x00,0x0d, 0x00,0x0e, 0x00,0x0c,                         /* sig algs */
        0x04,0x03, 0x05,0x03, 0x08,0x04, 0x08,0x05, 0x04,0x01, 0x05,0x01,
    0x00,0x2b, 0x00,0x03, 0x02, 0x03,0x04                    /* TLS 1.3 */
};

/*
 * ClientHello into out[5..] with one key share; cookie (whole extension
 * body from a HelloRetryRequest) may be NULL. Returns the message length.
 */
static size_t build_ch(pqpipe_conn *t, const unsigned char *rnd, const char *host,
                       int strict, unsigned group, const unsigned char *share,
                       size_t slen, const unsigned char *cookie, size_t clen)
{
    unsigned char *m, *p, *x;
    size_t hl;

    m = t->out + 5;
    p = m + 4;
    p = put16(p, 0x0303);
    memcpy(p, rnd + R_CR, 32);
    p += 32;
    *p++ = 32;
    memcpy(p, rnd + R_SID, 32);
    p += 32;
    p = put16(p, 6);
    p = put16(p, PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256);
    p = put16(p, PQPIPE_CIPHER_AES_256_GCM_SHA384);
    p = put16(p, PQPIPE_CIPHER_AES_128_GCM_SHA256);
    *p++ = 1;
    *p++ = 0;
    x = p;
    p += 2;
    hl = strlen(host);                      /* server_name */
    p = put16(p, 0);
    p = put16(p, (unsigned)hl + 5);
    p = put16(p, (unsigned)hl + 3);
    *p++ = 0;
    p = put16(p, (unsigned)hl);
    memcpy(p, host, hl);
    p += hl;
    if (strict) {
        memcpy(p, CH_GROUPS_STRICT, sizeof(CH_GROUPS_STRICT));
        p += sizeof(CH_GROUPS_STRICT);
    } else {
        memcpy(p, CH_GROUPS_ALL, sizeof(CH_GROUPS_ALL));
        p += sizeof(CH_GROUPS_ALL);
    }
    memcpy(p, CH_EXT, sizeof(CH_EXT));
    p += sizeof(CH_EXT);
    p = put16(p, 51);                       /* key_share */
    p = put16(p, (unsigned)slen + 6);
    p = put16(p, (unsigned)slen + 4);
    p = put16(p, group);
    p = put16(p, (unsigned)slen);
    memcpy(p, share, slen);
    p += slen;
    if (cookie != NULL) {
        p = put16(p, 44);
        p = put16(p, (unsigned)clen);
        memcpy(p, cookie, clen);
        p += clen;
    }
    put16(x, (unsigned)(p - x - 2));
    m[0] = 1;
    m[1] = 0;
    put16(m + 2, (unsigned)(p - m - 4));
    t->out_len = (size_t)(p - m);
    return t->out_len;
}

int pqpipe_handshake_opts(pqpipe_conn *t, const char *host, pqpipe_read_fn rd,
                          pqpipe_write_fn wr, void *io,
                          const pqpipe_trust *trust, time_t now,
                          unsigned flags)
{
    unsigned char rnd[R_LEN];
    unsigned char dk[MLKEM768_SK];
    unsigned char share[HYB_CSHARE];
    unsigned char ss[64];
    unsigned char hs_sec[48], c_hs[48], s_hs[48], ms[48], h[48], k[48];
    unsigned char cv[64 + 34 + 48];
    unsigned char kbuf[516];
    th_t th;
    br_x509_pkey leaf;
    unsigned char *m;
    const unsigned char *v, *peer, *cookie;
    cur_t c;
    size_t n, sslen, plen, clen, offered_slen, exp_plen, hl;
    long l, cipher;
    int r, ret, type, ver, hrr, sel, strict, h384;
    unsigned group, offered_group, hrr_cipher, ext_seen, ccs_zero, ccs_left;
    const br_x509_trust_anchor *tas;
    const pqp_sha256 *pin_hashes;
    size_t ntas;

    if (t == NULL) {
        return PQPIPE_E_IO;
    }
    pqp_zero(t, sizeof(*t));
    if (host == NULL || rd == NULL || wr == NULL) {
        t->state = 3;
        t->err = PQPIPE_E_IO;
        return PQPIPE_E_IO;
    }
    tas = trust != NULL ? trust->ta : NULL;
    pin_hashes = trust != NULL ? trust->pin_sha256 : NULL;
    ntas = trust != NULL ? trust->count : 0;
    t->rd = rd;
    t->wr = wr;
    t->io = io;
    if ((flags & ~PQPIPE_F_STRICT_GROUPS) != 0) {
        return fail(t, PQPIPE_E_PROTO);
    }
    n = strlen(host);
    if (n == 0 || n > 253) {
        return fail(t, PQPIPE_E_PROTO);
    }

    memset(rnd, 0, sizeof(rnd));
    memset(dk, 0, sizeof(dk));
    memset(share, 0, sizeof(share));
    memset(ss, 0, sizeof(ss));
    memset(hs_sec, 0, sizeof(hs_sec));
    memset(c_hs, 0, sizeof(c_hs));
    memset(s_hs, 0, sizeof(s_hs));
    memset(ms, 0, sizeof(ms));
    memset(h, 0, sizeof(h));
    memset(k, 0, sizeof(k));
    memset(&th, 0, sizeof(th));
    ret = 0;
    strict = (flags & PQPIPE_F_STRICT_GROUPS) != 0;

    if (get_random(rnd, sizeof(rnd)) != 0) {
        ret = fail(t, PQPIPE_E_RANDOM);
        goto out;
    }

    /* X25519MLKEM768 share: ML-KEM-768 ek || X25519 public key */
    r = pqpipe_mlkem768_keypair_derand(share, dk, rnd + R_MLKEM);
    if (r != 0 || PQPIPE_X25519.mulgen(share + MLKEM768_PK, rnd + R_X25519, 32,
                                        BR_EC_curve25519) != 32) {
        ret = fail(t, PQPIPE_E_ALGO);
        goto out;
    }
    offered_group = PQPIPE_GROUP_X25519MLKEM768;
    offered_slen = HYB_CSHARE;
    th_init(&th);
    n = build_ch(t, rnd, host, strict, offered_group, share, offered_slen,
                 NULL, 0);
    th_update(&th, -1, t->out + 5, n);
    r = seal(t, CT_HS);
    if (r != 0) {
        ret = fail(t, r);
        goto out;
    }

    /* ServerHello, or one HelloRetryRequest */
    hrr = 0;
    hrr_cipher = 0;
    h384 = 0;
    hl = 32;
    ccs_zero = 0;
    ccs_left = MAX_HANDSHAKE_CCS;
    for (;;) {
        type = hs_next(t, &n, hrr ? &ccs_left : &ccs_zero);
        if (type != 2) {
            ret = fail(t, type < 0 ? type : PQPIPE_E_PROTO);
            goto out;
        }
        c.p = t->hs + 4;
        c.e = t->hs + n;
        if (get(&c, 2) != 0x0303) {
            ret = fail(t, PQPIPE_E_ALGO);       /* RFC 8446 4.1.3: must be 0x0303 */
            goto out;
        }
        v = take(&c, 32);
        if (v == NULL) {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
        sel = memcmp(v, HRR_RANDOM, 32) == 0;
        l = get(&c, 1);
        v = take(&c, l);
        cipher = get(&c, 2);
        if (v == NULL || l != 32 || memcmp(v, rnd + R_SID, 32) != 0
            || (cipher != PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256
                && cipher != PQPIPE_CIPHER_AES_256_GCM_SHA384
                && cipher != PQPIPE_CIPHER_AES_128_GCM_SHA256)
            || get(&c, 1) != 0) {
            ret = fail(t, PQPIPE_E_ALGO);       /* includes any TLS 1.2 reply */
            goto out;
        }
        if (hrr && (unsigned)cipher != hrr_cipher) {
            ret = fail(t, PQPIPE_E_PROTO);      /* RFC 8446 4.1.4 */
            goto out;
        }
        if (get(&c, 2) != c.e - c.p) {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
        ver = 0;
        ext_seen = 0;
        group = 0;
        peer = NULL;
        cookie = NULL;
        plen = 0;
        clen = 0;
        while (c.p < c.e) {
            type = (int)get(&c, 2);
            l = get(&c, 2);
            v = take(&c, l);
            if (v == NULL) {
                ret = fail(t, PQPIPE_E_PROTO);
                goto out;
            }
            if (type == 43 && l == 2 && v[0] == 3 && v[1] == 4
                && !(ext_seen & 1u)) {
                ext_seen |= 1u;
                ver = 1;
            } else if (type == 51 && sel && l == 2 && !(ext_seen & 2u)) {
                ext_seen |= 2u;
                group = ((unsigned)v[0] << 8) | v[1];
            } else if (type == 51 && !sel && l >= 4 && !(ext_seen & 2u)
                       && (((long)v[2] << 8) | v[3]) == l - 4) {
                ext_seen |= 2u;
                group = ((unsigned)v[0] << 8) | v[1];
                peer = v + 4;
                plen = (size_t)l - 4;
            } else if (type == 44 && sel && l >= 3 && l <= 4096
                       && !(ext_seen & 4u)
                       && (((long)v[0] << 8) | v[1]) == l - 2) {
                ext_seen |= 4u;
                cookie = v;
                clen = (size_t)l;
            } else {
                ret = fail(t, PQPIPE_E_PROTO);  /* not offered or duplicate */
                goto out;
            }
        }
        if (!ver) {
            ret = fail(t, PQPIPE_E_ALGO);
            goto out;
        }
        h384 = (unsigned)cipher == PQPIPE_CIPHER_AES_256_GCM_SHA384;
        hl = h384 ? 48 : 32;
        if (!sel) {
            break;
        }
        if (hrr) {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
        if (group == 0) {
            if (cookie == NULL) {
                ret = fail(t, PQPIPE_E_PROTO);  /* RFC 8446 4.1.4: no change */
                goto out;
            }
            /* Cookie-only HRR: resend CH1's hybrid share with the cookie. */
        } else if (group == offered_group) {
            ret = fail(t, PQPIPE_E_PROTO);      /* RFC 8446 4.1.4: already sent */
            goto out;
        } else if (group == PQPIPE_GROUP_SECP384R1) {
            rnd[R_HRR] &= 0x7F;                 /* as BearSSL: below the order */
            rnd[R_HRR + 47] |= 0x01;
            if (br_ec_prime_i31.mulgen(share, rnd + R_HRR, 48, BR_EC_secp384r1)
                != P384_SHARE) {
                ret = fail(t, PQPIPE_E_ALGO);
                goto out;
            }
            offered_group = group;
            offered_slen = P384_SHARE;
        } else if (!strict && group == PQPIPE_GROUP_X25519) {
            if (PQPIPE_X25519.mulgen(share, rnd + R_HRR, 32, BR_EC_curve25519)
                != X25519_SHARE) {
                ret = fail(t, PQPIPE_E_ALGO);
                goto out;
            }
            offered_group = group;
            offered_slen = X25519_SHARE;
        } else if (!strict && group == PQPIPE_GROUP_SECP256R1) {
            rnd[R_HRR] &= 0x7F;
            rnd[R_HRR + 31] |= 0x01;
            if (br_ec_prime_i31.mulgen(share, rnd + R_HRR, 32, BR_EC_secp256r1)
                != P256_SHARE) {
                ret = fail(t, PQPIPE_E_ALGO);
                goto out;
            }
            offered_group = group;
            offered_slen = P256_SHARE;
        } else {
            ret = fail(t, PQPIPE_E_ALGO);
            goto out;
        }
        hrr = 1;
        hrr_cipher = (unsigned)cipher;
        th_out(&th, h384, h);                   /* message_hash(ClientHello1) */
        th_reset(&th, h384);
        k[0] = 254;
        k[1] = 0;
        k[2] = 0;
        k[3] = (unsigned char)hl;
        th_update(&th, h384, k, 4);
        th_update(&th, h384, h, hl);
        th_update(&th, h384, t->hs, n);
        m = t->out + 5;
        n = build_ch(t, rnd, host, strict, offered_group, share, offered_slen,
                     cookie, clen);
        th_update(&th, h384, m, n);
        hs_drop(t, hs_ready(t));
        if (t->hs_len != 0) {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
        r = seal(t, CT_HS);
        if (r != 0) {
            ret = fail(t, r);
            goto out;
        }
    }
    exp_plen = offered_group == PQPIPE_GROUP_X25519MLKEM768 ? HYB_SSHARE
             : offered_group == PQPIPE_GROUP_SECP384R1 ? P384_SHARE
             : offered_group == PQPIPE_GROUP_X25519 ? X25519_SHARE
             : P256_SHARE;
    if (peer == NULL || group != offered_group || plen != exp_plen) {
        ret = fail(t, PQPIPE_E_ALGO);
        goto out;
    }

    /* Shared secret for the negotiated group */
    if (group == PQPIPE_GROUP_X25519MLKEM768) {
        r = pqpipe_mlkem768_dec(ss, peer, dk) == 0;
        memcpy(share, peer + MLKEM768_CT, 32);
        r &= (int)PQPIPE_X25519.mul(share, 32, rnd + R_X25519, 32,
                                     BR_EC_curve25519);
        memcpy(ss + 32, share, 32);
        memset(k, 0, 32);
        r &= !ct_eq(ss + 32, k, 32);        /* RFC 8446 7.4.2: not all-zero */
        sslen = 64;
    } else if (group == PQPIPE_GROUP_SECP384R1) {
        memcpy(share, peer, P384_SHARE);
        r = (int)br_ec_prime_i31.mul(share, P384_SHARE, rnd + R_HRR, 48,
                                     BR_EC_secp384r1);
        memcpy(ss, share + 1, 48);
        sslen = 48;
    } else if (group == PQPIPE_GROUP_X25519) {
        memcpy(share, peer, X25519_SHARE);
        r = (int)PQPIPE_X25519.mul(share, X25519_SHARE, rnd + R_HRR, 32,
                                   BR_EC_curve25519);
        memcpy(ss, share, 32);
        memset(k, 0, 32);
        r &= !ct_eq(ss, k, 32);             /* RFC 8446 7.4.2: not all-zero */
        sslen = 32;
    } else {
        memcpy(share, peer, P256_SHARE);
        r = (int)br_ec_prime_i31.mul(share, P256_SHARE, rnd + R_HRR, 32,
                                     BR_EC_secp256r1);
        memcpy(ss, share + 1, 32);
        sslen = 32;
    }
    t->info.group = group;
    t->info.cipher = (unsigned)cipher;
    pqp_zero(dk, sizeof(dk));
    pqp_zero(share, sizeof(share));
    pqp_zero(rnd + R_MLKEM, sizeof(rnd) - R_MLKEM);
    th_update(&th, h384, t->hs, n);
    hs_drop(t, n);
    if (t->hs_len != 0) {
        ret = fail(t, PQPIPE_E_PROTO);      /* must end with the record */
        goto out;
    }
    if (!r && !FUZZING) {
        ret = fail(t, PQPIPE_E_ALGO);
        goto out;
    }

    /* Handshake key schedule (RFC 8446 7.1) */
    memset(h, 0, hl);
    hmac_h(h384, k, h, hl, h, hl);          /* early secret */
    pqp_x509_hash(h384, NOCTX, 0, h);       /* Hash("") */
    expand(h384, k, hl, k, "derived", h, hl);
    hmac_h(h384, hs_sec, k, hl, ss, sslen); /* handshake secret */
    pqp_zero(ss, sizeof(ss));
    th_out(&th, h384, h);
    expand(h384, c_hs, hl, hs_sec, "c hs traffic", h, hl);
    expand(h384, s_hs, hl, hs_sec, "s hs traffic", h, hl);
    pqp_x509_hash(h384, NOCTX, 0, h);       /* Hash("") */
    expand(h384, k, hl, hs_sec, "derived", h, hl);
    memset(h, 0, hl);
    hmac_h(h384, ms, k, hl, h, hl);         /* master secret */
    set_keys(t, 0, s_hs);

    /* EncryptedExtensions: only acknowledgements of what we sent */
    type = hs_next(t, &n, &ccs_left);
    if (type != 8) {
        ret = fail(t, type < 0 ? type : PQPIPE_E_PROTO);
        goto out;
    }
    c.p = t->hs + 4;
    c.e = t->hs + n;
    if (get(&c, 2) != c.e - c.p) {
        ret = fail(t, PQPIPE_E_PROTO);
        goto out;
    }
    ext_seen = 0;
    while (c.p < c.e) {
        type = (int)get(&c, 2);
        l = get(&c, 2);
        v = take(&c, l);
        if (v == NULL) {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
        if (type == 0 && l == 0 && !(ext_seen & 1u)) {
            ext_seen |= 1u;                 /* RFC 6066 3: empty server_name */
        } else if (type == 10 && l >= 4 && (l & 1) == 0 && !(ext_seen & 2u)
                   && (((long)v[0] << 8) | v[1]) == l - 2) {
            ext_seen |= 2u;                 /* RFC 8446 4.2.7: supported_groups */
        } else {
            ret = fail(t, PQPIPE_E_PROTO);
            goto out;
        }
    }
    th_update(&th, h384, t->hs, n);
    hs_drop(t, n);

    /* Certificate (a CertificateRequest is refused: no client auth) */
    type = hs_next(t, &n, &ccs_left);
    if (type != 11) {
        ret = fail(t, type < 0 ? type : PQPIPE_E_PROTO);
        goto out;
    }
    c.p = t->hs + 4;
    c.e = t->hs + n;
    if (get(&c, 1) != 0) {
        ret = fail(t, PQPIPE_E_PROTO);      /* request context must be empty */
        goto out;
    }
    r = do_certs(t, &c, host, now, tas, pin_hashes, ntas, &leaf, kbuf);
    if (r != 0) {
        ret = fail(t, r);
        goto out;
    }
    th_update(&th, h384, t->hs, n);
    hs_drop(t, n);

    /* CertificateVerify over the transcript so far */
    type = hs_next(t, &n, &ccs_left);
    if (type != 15) {
        ret = fail(t, type < 0 ? type : PQPIPE_E_PROTO);
        goto out;
    }
    c.p = t->hs + 4;
    c.e = t->hs + n;
    l = get(&c, 2);
    r = (int)get(&c, 2);
    v = take(&c, r);
    if (v == NULL || c.p != c.e) {
        ret = fail(t, PQPIPE_E_PROTO);
        goto out;
    }
    memset(cv, 0x20, 64);
    memcpy(cv + 64, "TLS 1.3, server CertificateVerify", 34);
    if (FAULT(2)) {
        th_update(&th, h384, "x", 1);
    }
    th_out(&th, h384, cv + 98);
    t->info.sig_scheme = (unsigned)l;
    r = check_sig((unsigned)l, &leaf, cv, 98 + hl, v, (size_t)r);
    if (r != 0 && !FUZZING) {
        ret = fail(t, r);
        goto out;
    }
    th_update(&th, h384, t->hs, n);
    hs_drop(t, n);

    /* Server Finished */
    type = hs_next(t, &n, &ccs_left);
    if (type != 20) {
        ret = fail(t, type < 0 ? type : PQPIPE_E_PROTO);
        goto out;
    }
    if (FAULT(1)) {
        th_update(&th, h384, "x", 1);
    }
    th_out(&th, h384, h);
    expand(h384, k, hl, s_hs, "finished", NOCTX, 0);
    hmac_h(h384, k, k, hl, h, hl);
    if (n != 4 + hl || (!ct_eq(k, t->hs + 4, hl) && !FUZZING)) {
        ret = fail(t, PQPIPE_E_FINISHED);
        goto out;
    }
    th_update(&th, h384, t->hs, n);
    hs_drop(t, n);
    if (t->hs_len != 0) {
        ret = fail(t, PQPIPE_E_PROTO);      /* key change at record end */
        goto out;
    }
    th_out(&th, h384, h);

    /* Dummy ChangeCipherSpec (compat mode), then client Finished */
    m = t->out + 5;
    m[0] = 1;
    t->out_len = 1;
    r = seal(t, CT_CCS);
    if (r != 0) {
        ret = fail(t, r);
        goto out;
    }
    set_keys(t, 1, c_hs);
    expand(h384, k, hl, c_hs, "finished", NOCTX, 0);
    m[0] = 20;
    m[1] = 0;
    m[2] = 0;
    m[3] = (unsigned char)hl;
    hmac_h(h384, m + 4, k, hl, h, hl);
    t->out_len = 4 + hl;
    r = seal(t, CT_HS);
    if (r != 0) {
        ret = fail(t, r);
        goto out;
    }

    /* Application traffic keys */
    expand(h384, k, hl, ms, "c ap traffic", h, hl);
    set_keys(t, 1, k);
    expand(h384, k, hl, ms, "s ap traffic", h, hl);
    set_keys(t, 0, k);
    t->state = 1;

out:
    pqp_zero(rnd, sizeof(rnd));
    pqp_zero(dk, sizeof(dk));
    pqp_zero(share, sizeof(share));
    pqp_zero(ss, sizeof(ss));
    pqp_zero(hs_sec, sizeof(hs_sec));
    pqp_zero(c_hs, sizeof(c_hs));
    pqp_zero(s_hs, sizeof(s_hs));
    pqp_zero(ms, sizeof(ms));
    pqp_zero(h, sizeof(h));
    pqp_zero(k, sizeof(k));
    pqp_zero(&th, sizeof(th));
    return ret;
}

int pqpipe_handshake(pqpipe_conn *t, const char *host, pqpipe_read_fn rd,
                     pqpipe_write_fn wr, void *io, const pqpipe_trust *trust,
                     time_t now)
{
    return pqpipe_handshake_opts(t, host, rd, wr, io, trust, now, 0u);
}

/* Post-handshake messages: NewSessionTicket (ignored), KeyUpdate. */
static int post_hs(pqpipe_conn *t, const unsigned char *b, size_t bn)
{
    size_t n, hl;
    int r, req, msgs, h384;

    h384 = t->info.cipher == PQPIPE_CIPHER_AES_256_GCM_SHA384;
    hl = h384 ? 48 : 32;
    msgs = 0;
    r = hs_add(t, b, bn);
    while (r == 0 && (n = hs_ready(t)) > 0) {
        if (++msgs > 1 && ++t->ctrl_recs > MAX_CTRL_RECS) {
            return PQPIPE_E_PROTO;
        }
        if (t->hs[0] == 24 && n == 5 && t->hs[4] <= 1) {
            req = t->hs[4];
            hs_drop(t, n);
            if (t->hs_len != 0) {
                return PQPIPE_E_PROTO;
            }
            expand(h384, t->rsec, hl, t->rsec, "traffic upd", NOCTX, 0);
            set_keys(t, 0, t->rsec);
            if (req && !t->wclosed) {
                r = pqpipe_flush(t);
                if (r == 0) {
                    memcpy(t->out + 5, "\x18\x00\x00\x01\x00", 5);
                    t->out_len = 5;
                    r = seal(t, CT_HS);
                    if (r == 0) {
                        expand(h384, t->wsec, hl, t->wsec, "traffic upd",
                               NOCTX, 0);
                        set_keys(t, 1, t->wsec);
                    }
                }
            }
        } else if (t->hs[0] == 4) {
            hs_drop(t, n);
        } else {
            return PQPIPE_E_PROTO;
        }
    }
    if (r == 0 && t->hs_len >= 4 && t->hs[1] != 0) {
        r = PQPIPE_E_PROTO;
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* Application data                                                    */
/* ------------------------------------------------------------------ */

int pqpipe_write(pqpipe_conn *t, const void *data, size_t len)
{
    const unsigned char *s;
    size_t k;
    int r;

    if (t == NULL || (len > 0 && data == NULL)) {
        return PQPIPE_E_IO;
    }
    if ((t->state != 1 && t->state != 2) || t->wclosed) {
        return t->state == 3 ? t->err : PQPIPE_E_IO;
    }
    s = (const unsigned char *)data;
    while (len > 0) {
        k = 16384 - t->out_len;
        if (k > len) {
            k = len;
        }
        memcpy(t->out + 5 + t->out_len, s, k);
        t->out_len += k;
        s += k;
        len -= k;
        if (t->out_len == 16384) {
            r = seal(t, CT_APP);
            if (r != 0) {
                return fail(t, r);
            }
        }
    }
    return 0;
}

int pqpipe_flush(pqpipe_conn *t)
{
    int r;

    if (t == NULL) {
        return PQPIPE_E_IO;
    }
    if ((t->state != 1 && t->state != 2) || t->wclosed) {
        return t->state == 3 ? t->err : PQPIPE_E_IO;
    }
    if (t->out_len == 0) {
        return 0;
    }
    r = seal(t, CT_APP);
    return r != 0 ? fail(t, r) : 0;
}

int pqpipe_read(pqpipe_conn *t, void *buf, size_t len)
{
    unsigned char *b;
    size_t n;
    int type, r;

    if (t == NULL || (len > 0 && buf == NULL)) {
        return PQPIPE_E_IO;
    }
    if (len == 0) {
        return t->state == 2 ? 0 : t->state == 3 ? t->err
             : t->state == 1 ? PQPIPE_E_WANT : PQPIPE_E_IO;
    }
    while (t->app_len == 0) {
        if (t->state != 1) {
            return t->state == 2 ? 0 : t->state == 3 ? t->err : PQPIPE_E_IO;
        }
        type = rec_next(t, &b, &n);
        if (type == PQPIPE_E_WANT) {
            return type;
        }
        if (t->hs_len > 0 && type != CT_HS) {
            /* RFC 8446 5.1: handshake messages must not interleave with data */
            r = type < 0 ? type
              : (type == CT_ALERT && n == 2 && !(b[0] == 1 && b[1] == 0))
                ? alert_err(b, n)
                : PQPIPE_E_PROTO;
            return fail(t, r);
        }
        if (type == CT_APP) {
            if (n == 0) {
                if (++t->ctrl_recs > MAX_CTRL_RECS) {
                    return fail(t, PQPIPE_E_PROTO);
                }
                continue;
            }
            t->ctrl_recs = 0;
            t->app = b;
            t->app_len = n;
            continue;
        }
        if (type == CT_ALERT && n == 2 && b[0] == 1 && b[1] == 0) {
            t->state = 2;           /* close_notify */
            pqp_zero(t->rkey, sizeof(t->rkey));
            pqp_zero(t->riv, sizeof(t->riv));
            pqp_zero(t->rsec, sizeof(t->rsec));
            return 0;
        }
        if (type == CT_HS) {
            if (++t->ctrl_recs > MAX_CTRL_RECS) {
                return fail(t, PQPIPE_E_PROTO);
            }
            r = post_hs(t, b, n);
        } else {
            r = type < 0 ? type : type == CT_ALERT ? alert_err(b, n) : PQPIPE_E_PROTO;
        }
        if (r != 0) {
            return fail(t, r);
        }
    }
    if (len > t->app_len) {
        len = t->app_len;
    }
    memcpy(buf, t->app, len);
    t->app += len;
    t->app_len -= len;
    return (int)len;
}

int pqpipe_idle(const pqpipe_conn *t)
{
    return t != NULL && t->state == 1 && t->app_len == 0
        && t->in_len == t->rec_len && t->out_len == 0;
}

size_t pqpipe_pending(const pqpipe_conn *t)
{
    return t != NULL ? t->app_len : 0;
}

int pqpipe_close_notify(pqpipe_conn *t)
{
    int r;

    if (t == NULL) {
        return PQPIPE_E_IO;
    }
    if (t->state == 3) {
        return t->err;
    }
    if (t->wclosed) {
        return 0;
    }
    if (t->state != 1 && t->state != 2) {
        return PQPIPE_E_IO;
    }
    r = t->out_len > 0 ? seal(t, CT_APP) : 0;
    if (r == 0) {
        t->out[5] = 1;                  /* warning */
        t->out[6] = 0;                  /* close_notify */
        t->out_len = 2;
        r = seal(t, CT_ALERT);
    }
    t->wclosed = 1;
    pqp_zero(t->wkey, sizeof(t->wkey));
    pqp_zero(t->wiv, sizeof(t->wiv));
    pqp_zero(t->wsec, sizeof(t->wsec));
    return r != 0 ? fail(t, r) : 0;
}

/* ------------------------------------------------------------------ */
/* Names                                                               */
/* ------------------------------------------------------------------ */

const char *pqpipe_strerror(int err)
{
    if (err <= PQPIPE_E_ALERT) {
        return "fatal alert from the server";
    }
    switch (err) {
    case 0:                     return "success";
    case PQPIPE_E_IO:           return "I/O error";
    case PQPIPE_E_EOF:          return "connection closed without close_notify";
    case PQPIPE_E_PROTO:        return "protocol error (malformed or unexpected message)";
    case PQPIPE_E_MAC:          return "record authentication failed";
    case PQPIPE_E_ALGO:         return "no common parameters (protocol version, cipher suite or key exchange group)";
    case PQPIPE_E_SIG:          return "server signature (CertificateVerify) invalid";
    case PQPIPE_E_FINISHED:     return "server Finished verification failed";
    case PQPIPE_E_RANDOM:       return "cannot read /dev/urandom";
    case PQPIPE_E_WANT:         return "no data available yet";
    case PQPIPE_E_KEYTYPE:      return "unsupported server certificate key type";
    case PQPIPE_E_X509_BAD:     return "certificate rejected (malformed, unsupported or constraint violated)";
    case PQPIPE_E_X509_EXPIRED: return "certificate expired or not yet valid (check the system clock)";
    case PQPIPE_E_X509_UNTRUSTED: return "certificate not trusted (no path to a trust anchor)";
    case PQPIPE_E_X509_NAME:    return "certificate does not match the host name";
    default:                    return "unknown error";
    }
}

static const struct {
    unsigned char code;
    const char *name;
} ALERTS[] = {
    { 0, "close_notify" }, { 10, "unexpected_message" },
    { 20, "bad_record_mac" }, { 22, "record_overflow" },
    { 40, "handshake_failure" }, { 42, "bad_certificate" },
    { 43, "unsupported_certificate" }, { 44, "certificate_revoked" },
    { 45, "certificate_expired" }, { 46, "certificate_unknown" },
    { 47, "illegal_parameter" }, { 48, "unknown_ca" },
    { 49, "access_denied" }, { 50, "decode_error" },
    { 51, "decrypt_error" }, { 70, "protocol_version" },
    { 71, "insufficient_security" }, { 80, "internal_error" },
    { 86, "inappropriate_fallback" }, { 90, "user_canceled" },
    { 109, "missing_extension" }, { 110, "unsupported_extension" },
    { 112, "unrecognized_name" }, { 116, "certificate_required" },
    { 120, "no_application_protocol" }
};

const char *pqpipe_alert_name(int desc)
{
    size_t i;

    for (i = 0; i < sizeof(ALERTS) / sizeof(ALERTS[0]); i++) {
        if (ALERTS[i].code == desc) {
            return ALERTS[i].name;
        }
    }
    return "unknown";
}

const char *pqpipe_group_name(unsigned group)
{
    switch (group) {
    case PQPIPE_GROUP_X25519MLKEM768: return "X25519MLKEM768";
    case PQPIPE_GROUP_SECP384R1:      return "secp384r1";
    case PQPIPE_GROUP_X25519:         return "x25519";
    case PQPIPE_GROUP_SECP256R1:      return "secp256r1";
    default:                          return "unknown";
    }
}

const char *pqpipe_cipher_name(unsigned cipher)
{
    switch (cipher) {
    case PQPIPE_CIPHER_CHACHA20_POLY1305_SHA256:
        return "TLS_CHACHA20_POLY1305_SHA256";
    case PQPIPE_CIPHER_AES_256_GCM_SHA384:
        return "TLS_AES_256_GCM_SHA384";
    case PQPIPE_CIPHER_AES_128_GCM_SHA256:
        return "TLS_AES_128_GCM_SHA256";
    default:
        return "unknown";
    }
}

const char *pqpipe_sig_name(unsigned scheme)
{
    switch (scheme) {
    case 0x0403: return "ecdsa_secp256r1_sha256";
    case 0x0503: return "ecdsa_secp384r1_sha384";
    case 0x0804: return "rsa_pss_rsae_sha256";
    case 0x0805: return "rsa_pss_rsae_sha384";
    default:     return "unknown";
    }
}
