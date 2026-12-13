/*
 * fuzz_x509.c - concatenated DER certificates -> pqp_x509_verify_chain,
 * pqp_x509_anchor_info, pqpipe_trust_add_der and pqp_x509_dn_cn.
 * data[0] picks the host name. Each certificate is an exact-size heap
 * copy so ASan sees any over-read.
 */
#include "internal.h"
#include "fuzz.h"
#include <stdlib.h>
#include <string.h>

static pqpipe_trust *g_trust;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    char err[300];
    (void)argc; (void)argv;
    g_trust = pqpipe_trust_new(1);
    if (getenv("FUZZ_CAFILE") != NULL) {
        pqpipe_trust_add_pem_file(g_trust, getenv("FUZZ_CAFILE"), err, sizeof err);
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
    static const char *hosts[4] = { "api.anthropic.com", "good.test", "a.wild.test", "x" };
    const unsigned char *certs[X509_MAX_CHAIN];
    size_t lens[X509_MAX_CHAIN], off, len, nc, i, hl, path, anchor;
    const unsigned char *dn, *copy[X509_MAX_CHAIN];
    size_t dnl;
    br_x509_pkey key;
    int ca;
    const char *host;
    char cn[64];
    pqpipe_trust *tr;

    if (size < 1) return 0;
    host = hosts[data[0] & 3];
    off = 1;
    nc = 0;
    while (off < size && nc < X509_MAX_CHAIN) {
        len = size - off;
        if (size - off >= 2 && data[off] == 0x30) {
            hl = 2; i = data[off + 1];
            if (i & 0x80) {
                size_t k = i & 0x7F; i = 0;
                if (k <= 3 && size - off >= 2 + k) {
                    size_t j;
                    for (j = 0; j < k; j++) i = (i << 8) | data[off + 2 + j];
                    hl = 2 + k;
                }
            }
            if (hl + i <= size - off) len = hl + i;
        }
        copy[nc] = malloc(len ? len : 1);
        memcpy((void *)copy[nc], data + off, len);
        certs[nc] = copy[nc];
        lens[nc] = len;
        nc++;
        off += len;
    }
    pqp_x509_verify_chain(certs, lens, nc, host, 1797120000, g_trust->ta,
                          g_trust->pin_sha256, g_trust->count, &key, &path,
                          &anchor);
    tr = pqpipe_trust_new(0);
    for (i = 0; i < nc; i++) {
        if (pqp_x509_anchor_info(certs[i], lens[i], &dn, &dnl, &key, &ca) == 0) {
            pqp_x509_dn_cn(dn, dnl, cn, sizeof cn);
        }
        if (i > 0) {
            pqpipe_trust_add_der(tr, certs[i], lens[i]);
        }
    }
    /* the chain against anchors made from its own later certificates */
    anchor = (size_t)-1;
    if (nc > 1) {
        pqp_x509_verify_chain(certs, lens, nc, host, 1797120000, tr->ta,
                              tr->pin_sha256, tr->count, &key, &path, &anchor);
        if (anchor < tr->count) {
            pqp_x509_dn_cn(tr->ta[anchor].dn.data, tr->ta[anchor].dn.len, cn, sizeof cn);
        }
    }
    /* exercise the PEM / base64 loader directly on raw fuzzer input */
    pqp_trust_add_pem_buf(tr, data + 1, size - 1);
    pqpipe_trust_free(tr);
    for (i = 0; i < nc; i++) {
        free((void *)copy[i]);
    }
    return 0;
}
