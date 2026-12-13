/*
 * fetch.c - use libpqpipe.a from a C program
 *
 *   fetch HOST [PORT]
 *
 * Connects to HOST:PORT (default 443), runs the TLS 1.3 handshake with
 * the embedded trust anchors, sends an HTTP GET and prints the reply.
 *
 *   cc -I/usr/local/include -o fetch examples/fetch.c /usr/local/lib/libpqpipe.a
 *   ./fetch example.com
 *
 * C89 with POSIX sockets.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "pqpipe.h"

/* About 49 KB: make it static or malloc it, not a local. Zeroed. */
static pqpipe_conn conn;

/* I/O callbacks: bytes moved, 0 at end of stream, -1 on error. */
static int sock_read(void *io, unsigned char *buf, size_t len)
{
    return (int)read(*(int *)io, buf, len);
}

static int sock_write(void *io, const unsigned char *buf, size_t len)
{
    return (int)write(*(int *)io, buf, len);
}

/* A connected TCP socket (IPv4, as on Mac OS X 10.0), or -1. */
static int tcp_connect(const char *host, int port)
{
    struct hostent *he;
    struct sockaddr_in sa;
    int fd;

    he = gethostbyname(host);
    if (he == NULL || he->h_addrtype != AF_INET) {
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    memcpy(&sa.sin_addr, he->h_addr_list[0], 4);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        fd = -1;
    }
    return fd;
}

int main(int argc, char **argv)
{
    pqpipe_trust *trust;
    char req[512], buf[4096];
    int fd, r;

    if (argc < 2 || strlen(argv[1]) > 253) {
        fprintf(stderr, "usage: fetch HOST [PORT]\n");
        return 2;
    }
    trust = pqpipe_trust_new(1);            /* the embedded roots */
    if (trust == NULL) {
        return 1;
    }
    fd = tcp_connect(argv[1], argc > 2 ? atoi(argv[2]) : 443);
    if (fd < 0) {
        fprintf(stderr, "fetch: cannot connect to %s\n", argv[1]);
        return 1;
    }

    /* Blocking socket: the handshake needs blocking I/O. */
    r = pqpipe_handshake(&conn, argv[1], sock_read, sock_write, &fd, trust,
                         time(NULL));
    if (r != 0) {
        fprintf(stderr, "fetch: %s\n", pqpipe_strerror(r));
        return 1;
    }
    fprintf(stderr, "fetch: %s, anchor \"%s\"\n",
            pqpipe_group_name(conn.info.group), conn.info.anchor_cn);

    sprintf(req, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
            argv[1]);
    if (pqpipe_write(&conn, req, strlen(req)) != 0 || pqpipe_flush(&conn) != 0) {
        fprintf(stderr, "fetch: %s\n", pqpipe_strerror(conn.err));
        return 1;
    }
    pqpipe_close_notify(&conn);             /* nothing more to send */

    while ((r = pqpipe_read(&conn, buf, sizeof(buf))) > 0) {
        fwrite(buf, 1, (size_t)r, stdout);
    }
    close(fd);
    pqpipe_trust_free(trust);

    /*
     * 0: the server sent close_notify. PQPIPE_E_EOF after our close_notify:
     * the server closed TCP without one; HTTP's own framing tells whether
     * the reply is complete.
     */
    if (r == 0 || r == PQPIPE_E_EOF) {
        return 0;
    }
    fprintf(stderr, "fetch: %s\n", pqpipe_strerror(r));
    return 1;
}
