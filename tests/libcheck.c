/*
 * libcheck.c - links libpqpipe.a through the public header alone (no
 * include path: strict C89 against ../src/pqpipe.h), the way another
 * program would. Also the README's library example.
 *
 *   libcheck            offline: trust store and names only
 *   libcheck HOST       GET / over TLS 1.3 to HOST:443, print the reply
 */
#include "../src/pqpipe.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

static int rd(void *io, unsigned char *buf, size_t len)
{
    return (int)read(*(int *)io, buf, len);
}

static int wr(void *io, const unsigned char *buf, size_t len)
{
    return (int)write(*(int *)io, buf, len);
}

static pqpipe_conn conn;            /* ~49 KB: static, not on the stack */

int main(int argc, char **argv)
{
    pqpipe_trust *trust;
    struct hostent *he;
    struct sockaddr_in sa;
    char req[300], buf[4096];
    int fd, r;

    trust = pqpipe_trust_new(1);        /* the embedded roots */
    if (trust == NULL || pqpipe_trust_count(trust) != 4) {
        return 1;
    }
    if (argc < 2) {
        printf("libcheck: %lu anchors, %s\n",
               (unsigned long)pqpipe_trust_count(trust),
               pqpipe_strerror(PQPIPE_E_X509_UNTRUSTED));
        pqpipe_trust_free(trust);
        return 0;
    }

    he = gethostbyname(argv[1]);
    if (he == NULL) {
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(443);
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        return 1;
    }

    r = pqpipe_handshake(&conn, argv[1], rd, wr, &fd, trust, time(NULL));
    if (r != 0) {
        fprintf(stderr, "handshake: %s\n", pqpipe_strerror(r));
        return 1;
    }
    printf("[%s, anchor %s]\n", pqpipe_group_name(conn.info.group),
           conn.info.anchor_cn);
    sprintf(req, "GET / HTTP/1.1\r\nHost: %.200s\r\nConnection: close\r\n\r\n",
            argv[1]);
    if (pqpipe_write(&conn, req, strlen(req)) != 0 || pqpipe_flush(&conn) != 0) {
        return 1;
    }
    while ((r = pqpipe_read(&conn, buf, sizeof(buf))) > 0) {
        fwrite(buf, 1, (size_t)r, stdout);
    }
    pqpipe_close_notify(&conn);
    close(fd);
    pqpipe_trust_free(trust);
    /* 0: close_notify; PQPIPE_E_EOF: TCP close without it */
    return r == 0 || r == PQPIPE_E_EOF ? 0 : 1;
}
