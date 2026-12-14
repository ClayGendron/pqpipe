/*
 * fuzz_tls.c - server byte stream -> pqpipe_handshake / pqpipe_read
 *
 * Built twice: fuzz_pq with PQPIPE_FUZZ (null cipher, fixed randomness,
 * verification failures ignored, so every parser is reachable) and
 * fuzz_pq_real (release code paths). data[0] picks the read chunk size,
 * the host name and the application read size; the rest is what the
 * "server" sends. FUZZ_CAFILE adds a PEM file to the trust store.
 */
#include "pqpipe.h"
#include "fuzz.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static const unsigned char *g_d;
static size_t g_n, g_off, g_chunk;
static int g_nb, g_want_flip;
static time_t g_now;
static pqpipe_trust *g_trust;

static int rd(void *c, unsigned char *b, size_t n)
{
    size_t k;
    (void)c;
    if (g_nb) {
        g_want_flip ^= 1;
        if (g_want_flip) return PQPIPE_WOULDBLOCK;
    }
    if (g_off >= g_n) return 0;
    k = g_n - g_off;
    if (k > n) k = n;
    if (g_chunk && k > g_chunk) k = g_chunk;
    memcpy(b, g_d + g_off, k);
    g_off += k;
    return (int)k;
}

static int wr(void *c, const unsigned char *b, size_t n)
{
    (void)c; (void)b;
    return (int)n;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    char err[300];
    (void)argc; (void)argv;
    g_trust = pqpipe_trust_new(1);
    if (getenv("FUZZ_CAFILE") != NULL) {
        pqpipe_trust_add_pem_file(g_trust, getenv("FUZZ_CAFILE"), err, sizeof err);
    }
    g_now = 1797120000;     /* 2026-12-13 */
    return 0;
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size)
{
    static pqpipe_conn t;
    unsigned char buf[300];
    int n;

    if (size < 1) return 0;
    g_chunk = (data[0] & 0x80) ? 0 : (size_t)(data[0] % 41) + 1;
    g_d = data + 1;
    g_n = size - 1;
    g_off = 0;
    g_nb = 0;
    g_want_flip = 0;
    n = pqpipe_handshake_opts(&t, (data[0] & 0x40) ? "good.test" : "api.anthropic.com",
                              rd, wr, NULL, g_trust, g_now,
                              (data[0] & 0x08) ? PQPIPE_F_STRICT_GROUPS : 0u);
    if (getenv("FUZZ_VERBOSE")) fprintf(stderr, "handshake %d\n", n);
    if (n == 0) {
        g_nb = (data[0] & 0x10) != 0;
        pqpipe_write(&t, "GET / HTTP/1.1\r\n\r\n", 18);
        pqpipe_flush(&t);
        for (;;) {
            n = pqpipe_read(&t, buf, (data[0] & 0x20) ? 7 : sizeof buf);
            if (n == PQPIPE_E_WANT) continue;
            if (n <= 0) break;
            if (getenv("FUZZ_VERBOSE")) fprintf(stderr, "  read %d [%.*s]\n", n, n, buf);
            pqpipe_idle(&t);
            pqpipe_pending(&t);
        }
        if (getenv("FUZZ_VERBOSE")) fprintf(stderr, "  end %d\n", n);
        pqpipe_close_notify(&t);
        pqpipe_write(&t, "x", 1);
    }
    pqpipe_zero(&t);
    return 0;
}
