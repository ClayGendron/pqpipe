/*
 * libcheck.c - links libpqpipe.a through the public header alone (no
 * include path: strict C89 against ../src/pqpipe.h), the way another
 * program would, and checks the calls that need no server. Test code
 * only; examples/fetch.c is the full library example.
 */
#include "../src/pqpipe.h"

#include <stdio.h>
#include <string.h>

static pqpipe_conn conn;            /* ~49 KB: static, not on the stack */

int main(void)
{
    pqpipe_trust *trust;
    int bad;

    bad = 0;
    trust = pqpipe_trust_new(1);        /* the embedded roots */
    if (trust == NULL || pqpipe_trust_count(trust) != 4) {
        return 1;
    }
    if (strcmp(pqpipe_group_name(PQPIPE_GROUP_X25519MLKEM768), "X25519MLKEM768") != 0
        || strcmp(pqpipe_alert_name(40), "handshake_failure") != 0
        || pqpipe_idle(&conn) != 0 || pqpipe_pending(&conn) != 0
        || pqpipe_write(&conn, "x", 1) != PQPIPE_E_IO) {
        bad = 1;
    }
    printf("libcheck: %lu anchors, %s\n",
           (unsigned long)pqpipe_trust_count(trust),
           pqpipe_strerror(PQPIPE_E_X509_UNTRUSTED));
    pqpipe_zero(&conn);
    pqpipe_trust_free(trust);
    return bad;
}
