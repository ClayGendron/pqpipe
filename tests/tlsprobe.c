/*
 * tlsprobe.c - test client built with PQPIPE_TEST_HOOK
 *
 *   tlsprobe CONNECT_HOST PORT NAME [CAFILE|-] [FAULT] [VERIFY_NAME]
 *
 * One handshake to CONNECT_HOST:PORT with SNI NAME, one HTTP GET, then
 * reads to the end. Prints one line:
 *   OK 0 group=0x11ec bytes=N [first line]      clean close_notify
 *   READ_FAIL <err> group=... bytes=N [...]     handshake ok, read error
 *   HANDSHAKE_FAIL <err>
 * CAFILE is added to the embedded roots ("-": embedded only). FAULT 1/2
 * corrupt the transcript before the server Finished / CertificateVerify
 * check; VERIFY_NAME checks the certificate against another name than
 * the SNI. Test code only.
 */
#include "pqpipe.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>

extern int pqp_test_fault;
extern const char *pqp_test_verify_name;

static int rd(void *c, unsigned char *b, size_t n)
{
    ssize_t r = read(*(int *)c, b, n);
    return r < 0 ? -1 : (int)r;
}

static int wr(void *c, const unsigned char *b, size_t n)
{
    ssize_t r = write(*(int *)c, b, n);
    return r <= 0 ? -1 : (int)r;
}

int main(int argc, char **argv)
{
    static pqpipe_conn t;
    pqpipe_trust *trust;
    struct hostent *he;
    struct sockaddr_in a;
    char err[300], req[512], buf[4096], head[201];
    int fd, r, n, total, k;
    unsigned hs_flags;
    struct timeval tv;

    if (argc < 4) {
        fprintf(stderr, "usage: tlsprobe HOST PORT NAME [CAFILE|-] [FAULT] [VERIFY_NAME|-] [FLAGS]\n");
        return 2;
    }
    trust = pqpipe_trust_new(1);
    if (trust == NULL) {
        printf("CONFIG out of memory\n");
        return 1;
    }
    if (argc > 4 && strcmp(argv[4], "-") != 0
        && pqpipe_trust_add_pem_file(trust, argv[4], err, sizeof(err)) < 0) {
        printf("CONFIG %s\n", err);
        return 1;
    }
    pqp_test_fault = argc > 5 ? atoi(argv[5]) : 0;
    pqp_test_verify_name = (argc > 6 && strcmp(argv[6], "-") != 0) ? argv[6] : NULL;
    hs_flags = argc > 7 ? (unsigned)atoi(argv[7]) : 0u;
    he = gethostbyname(argv[1]);
    if (he == NULL) {
        printf("RESOLVE\n");
        return 1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)atoi(argv[2]));
    memcpy(&a.sin_addr, he->h_addr_list[0], 4);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    tv.tv_sec = 15;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        printf("CONNECT\n");
        return 1;
    }
    r = pqpipe_handshake_opts(&t, argv[3], rd, wr, &fd, trust, time(NULL), hs_flags);
    if (r != 0) {
        printf("HANDSHAKE_FAIL %d\n", r);
        return 1;
    }
    sprintf(req, "GET /v1/models HTTP/1.1\r\nHost: %.200s\r\nConnection: close\r\n\r\n",
            argv[3]);
    if (pqpipe_write(&t, req, strlen(req)) != 0 || pqpipe_flush(&t) != 0) {
        printf("WRITE_FAIL %d\n", t.err);
        return 1;
    }
    total = 0;
    head[0] = 0;
    for (;;) {
        n = pqpipe_read(&t, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        if (total < 200) {
            k = n < 200 - total ? n : 200 - total;
            memcpy(head + total, buf, (size_t)k);
            head[total + k] = 0;
        }
        total += n;
    }
    head[strcspn(head, "\r\n")] = 0;
    printf("%s %d group=0x%04x bytes=%d [%.60s]\n", n == 0 ? "OK" : "READ_FAIL",
           n, t.info.group, total, head);
    pqpipe_trust_free(trust);
    return n == 0 ? 0 : 1;
}
