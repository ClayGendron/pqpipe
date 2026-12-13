/*
 * unit.c - offline checks of the library pieces that need no server:
 * trust store, DN common names, error/alert/group names, the
 * non-blocking read path and close_notify states. Test code only.
 */
#include "internal.h"
#include <stdio.h>
#include <string.h>

static int g_fail;

#define CHECK(c) do { if (!(c)) { printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); g_fail++; } } while (0)

static int g_rd_ret;
static int g_wr_bytes;

static int rd(void *io, unsigned char *b, size_t n)
{
    (void)io; (void)b; (void)n;
    return g_rd_ret;
}

static int wr(void *io, const unsigned char *b, size_t n)
{
    (void)io; (void)b;
    g_wr_bytes += (int)n;
    return (int)n;
}

int main(int argc, char **argv)
{
    static pqpipe_conn c;
    static const char *const cns[4] = {
        "GTS Root R3", "GTS Root R4", "ISRG Root X2", "SSL.com TLS ECC Root CA 2022"
    };
    pqpipe_trust *tr;
    char err[300], cn[64];
    size_t i;
    int r;

    /* trust store */
    tr = pqpipe_trust_new(1);
    CHECK(tr != NULL && pqpipe_trust_count(tr) == 4);
    for (i = 0; tr != NULL && i < 4; i++) {
        pqp_x509_dn_cn(tr->ta[i].dn.data, tr->ta[i].dn.len, cn, sizeof(cn));
        CHECK(strcmp(cn, cns[i]) == 0);
        CHECK(tr->ta[i].pkey.key_type == BR_KEYTYPE_EC
              && tr->ta[i].pkey.key.ec.curve == BR_EC_secp384r1);
    }
    pqp_x509_dn_cn(tr->ta[0].dn.data, tr->ta[0].dn.len, cn, 4);
    CHECK(strcmp(cn, "GTS") == 0);
    CHECK(pqpipe_trust_add_pem_file(tr, "/nonexistent/ca.pem", err, sizeof(err)) == -1);
    CHECK(strstr(err, "cannot open") != NULL);
    for (i = 1; i < (size_t)argc; i++) {        /* anchors/*.pem */
        r = pqpipe_trust_add_pem_file(tr, argv[i], err, sizeof(err));
        CHECK(r == 1);
    }
    CHECK(pqpipe_trust_count(tr) == 4 + (size_t)(argc - 1));
    CHECK(pqpipe_trust_add_der(tr, (const unsigned char *)"\x30\x00", 2) == -1);
    pqpipe_trust_free(tr);
    tr = pqpipe_trust_new(0);
    CHECK(tr != NULL && pqpipe_trust_count(tr) == 0);
    CHECK(pqpipe_trust_add_pem_file(tr, "Makefile", err, sizeof(err)) == -1);
    CHECK(strstr(err, "no usable") != NULL);
    pqpipe_trust_free(tr);
    pqpipe_trust_free(NULL);

    /* names */
    CHECK(strcmp(pqpipe_group_name(0x11EC), "X25519MLKEM768") == 0);
    CHECK(strcmp(pqpipe_group_name(0x0018), "secp384r1") == 0);
    CHECK(strcmp(pqpipe_group_name(0x0017), "unknown") == 0);
    CHECK(strcmp(pqpipe_alert_name(40), "handshake_failure") == 0);
    CHECK(strcmp(pqpipe_alert_name(200), "unknown") == 0);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_EXPIRED), "expired") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_UNTRUSTED), "not trusted") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_X509_NAME), "host name") != NULL);
    CHECK(strstr(pqpipe_strerror(PQPIPE_E_ALERT - 40), "alert") != NULL);
    /* " TLS 1." on stderr means "handshake done" to CodeOSX (main.c) */
    for (r = 0; r >= PQPIPE_E_X509_NAME; r--) {
        CHECK(strstr(pqpipe_strerror(r), " TLS 1.") == NULL);
    }

    /* x509: nothing to verify */
    {
        br_x509_pkey k;
        CHECK(pqp_x509_verify_chain(NULL, NULL, 0, "x", 0, NULL, 0, &k, NULL, NULL)
              == X509_E_BAD);
    }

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
    g_rd_ret = PQPIPE_WOULDBLOCK;
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_WANT);
    CHECK(c.state == 1 && pqpipe_pending(&c) == 0);
    CHECK(pqpipe_write(&c, "hello", 5) == 0 && c.out_len == 5);
    g_wr_bytes = 0;
    CHECK(pqpipe_close_notify(&c) == 0);
    CHECK(g_wr_bytes == 5 + 5 + 5 + 2);         /* data record + alert record */
    CHECK(c.wclosed == 1);
    CHECK(pqpipe_close_notify(&c) == 0);        /* idempotent */
    CHECK(pqpipe_write(&c, "x", 1) == PQPIPE_E_IO);
    g_rd_ret = 0;
    CHECK(pqpipe_read(&c, err, sizeof(err)) == PQPIPE_E_EOF);
    CHECK(c.state == 3);

    /* the handshake needs blocking I/O: WOULDBLOCK there is an I/O error */
    memset(&c, 0, sizeof(c));
    g_rd_ret = PQPIPE_WOULDBLOCK;
    tr = pqpipe_trust_new(1);
    CHECK(pqpipe_handshake(&c, "example.com", rd, wr, NULL, tr, 0) == PQPIPE_E_IO);
    pqpipe_trust_free(tr);

    printf("unit: %s (%d failure%s)\n", g_fail ? "FAIL" : "ok", g_fail,
           g_fail == 1 ? "" : "s");
    return g_fail != 0;
}
