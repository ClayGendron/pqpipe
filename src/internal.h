/*
 * internal.h - declarations shared by pqpipe's own source files
 *
 * Not installed. Every non-static symbol here carries the pqp_ prefix so
 * libpqpipe.a does not collide with the programs that link it (BearSSL's
 * br_* and mlkem-native's pqpipe_mlkem768_* names are also inside).
 *
 * C89. Compatible with Mac OS X 10.0+.
 */

#ifndef PQPIPE_INTERNAL_H
#define PQPIPE_INTERNAL_H

#include <stddef.h>
#include <time.h>
#include "bearssl.h"
#include "pqpipe.h"

/* ------------------------------------------------------------------ */
/* x509.c: narrow X.509 chain validation                               */
/* ------------------------------------------------------------------ */

#define X509_OK           0
#define X509_E_BAD       (-1)   /* malformed, unsupported, constraint violated */
#define X509_E_EXPIRED   (-2)   /* outside a validity period */
#define X509_E_UNTRUSTED (-3)   /* no path to a trust anchor */
#define X509_E_NAME      (-4)   /* host name not in the certificate */

#define X509_MAX_CHAIN    8

typedef struct {
    unsigned char b[32];
} pqp_sha256;

/*
 * Validate certs[0..n-1] (leaf first, as received) for host at time now
 * against the trust anchors. pin_hashes (ntas entries, or NULL) holds
 * the DER SHA-256 digest of each non-CA pinned leaf entry. On success
 * *leaf_key points into certs[0]; *path_len (certificates used, leaf
 * included) and *anchor (index into tas) are set if non-NULL.
 */
int pqp_x509_verify_chain(const unsigned char *const *certs,
                          const size_t *lens, size_t n, const char *host,
                          time_t now, const br_x509_trust_anchor *tas,
                          const pqp_sha256 *pin_hashes, size_t ntas,
                          br_x509_pkey *leaf_key, size_t *path_len,
                          size_t *anchor);

/*
 * DER reader: one TLV with the given tag at *p. Returns 0 and advances *p
 * past it, or -1 if malformed/truncated.
 */
int pqp_x509_der(const unsigned char **p, const unsigned char *end, int tag,
                 const unsigned char **val, size_t *len);

/*
 * Subject DN (whole TLV), public key and cA flag of one certificate, for
 * trust anchors loaded from a file. Returns 0 or -1.
 */
int pqp_x509_anchor_info(const unsigned char *der, size_t len,
                         const unsigned char **dn, size_t *dn_len,
                         br_x509_pkey *key, int *is_ca);

/* SHA-384 (sha384 != 0) or SHA-256 of data into out; returns the length. */
size_t pqp_x509_hash(int sha384, const void *data, size_t len,
                     unsigned char *out);

/* Strict DER ASN.1 ECDSA signature verification (rejects r == 0 / s == 0). */
int pqp_x509_ecdsa_vrfy(const unsigned char *hv, size_t hl,
                        const br_ec_public_key *pk,
                        const unsigned char *sig, size_t slen);

/* RSA-PSS verification (RFC 8017 9.1.2, MGF1 + sLen == hLen). */
int pqp_x509_rsapss_vrfy(int sha384, const unsigned char *hv, size_t hl,
                         const br_rsa_public_key *pk,
                         const unsigned char *sig, size_t slen);

/* Non-elidable memory wipe (volatile byte loop). */
void pqp_zero(void *p, size_t n);

/*
 * Printable common name of a DER Name into out (NUL-terminated, truncated
 * to out_size - 1, non-printable bytes as '?'); "" if there is none.
 */
void pqp_x509_dn_cn(const unsigned char *dn, size_t dn_len, char *out,
                    size_t out_size);

/* ------------------------------------------------------------------ */
/* anchors.c: trust store                                              */
/* ------------------------------------------------------------------ */

struct pqpipe_trust {
    br_x509_trust_anchor *ta;
    pqp_sha256 *pin_sha256;          /* DER SHA-256 for non-CA pinned leaves */
    size_t count;
    size_t cap;
    size_t embedded;        /* first `embedded` entries point at static data */
};

/* Parse PEM certificates from an in-memory buffer; returns count added (>= 0). */
int pqp_trust_add_pem_buf(pqpipe_trust *trust, const unsigned char *data,
                          size_t len);

#endif /* PQPIPE_INTERNAL_H */
