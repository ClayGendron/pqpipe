/*
 * main.c - the pqpipe command
 *
 *   pqpipe [-v] [-s] [-P] [-S] [-t SEC] [-c CAFILE] [-n NAME] host[:port]
 *   pqpipe -V | -h
 *
 * Connects to host:port (default 443), runs a TLS 1.3 handshake with
 * X25519MLKEM768 key exchange (and classical fallback unless -P), then
 * relays stdin to the server and the server to stdout as plaintext, like
 * `openssl s_client -quiet` or a TLS netcat. Any program can spawn it as
 * its TLS helper.
 *
 * End of stdin sends close_notify (TLS 1.3 half-close) and keeps reading
 * until the server closes. Exit status: 0 after the server's close_notify
 * (or, once our close_notify is sent, a plain TCP close: many servers
 * answer a client's close_notify that way), 1 on any connection or TLS
 * failure (one line on stderr), 2 on usage or configuration errors.
 *
 * Only calls Mac OS X 10.0 already had: gethostbyname, select, fcntl,
 * read/write (getaddrinfo, for IPv6, with -DPQPIPE_HAVE_GETADDRINFO).
 *
 * C89. Compatible with Mac OS X 10.0+ and other POSIX systems.
 */

#include "pqpipe.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#define PROG "pqpipe"

/*
 * Programs that run pqpipe -v (CodeOSX) take the first stderr line with
 * " TLS 1." in it as "handshake done". Only the line printed after the
 * handshake may contain that text: not the usage, not an error message.
 */

static pqpipe_conn g_conn;              /* ~49 KB: keep it off the stack */
static unsigned char g_buf[16384];
static const char *g_host;
static const char *g_port;
static int g_nonblock;
static int g_has_deadline;
static long g_timeout_sec;
static struct timeval g_deadline;

static void usage(void)
{
    fputs("usage: pqpipe [-v] [-s] [-P] [-S] [-t SEC] [-c CAFILE] [-n NAME] host[:port]\n"
          "  Post-quantum TLS (TLS 1.3, X25519MLKEM768) to host:port (default 443);\n"
          "  relays stdin to the server and the server to stdout.\n"
          "  -v         print the negotiated group, cipher and chain to stderr\n"
          "  -s         require server close_notify even after stdin ends\n"
          "  -P         strict groups: only X25519MLKEM768 and secp384r1\n", stderr);
    fputs("  -S         also trust the system CA bundle\n"
          "  -t SEC     handshake and connect timeout in seconds (1 to 3600)\n"
          "  -c CAFILE  also trust the certificates in this PEM file\n"
          "             (default: $PQPIPE_CA_FILE, if set)\n"
          "  -n NAME    server name for SNI and certificate check (default: host)\n"
          "  -V         print the version\n"
          "  -h         print this help\n", stderr);
}

static void fputs_safe(const char *s, FILE *f)
{
    unsigned char ch;

    while ((ch = (unsigned char)*s++) != '\0') {
        fputc((ch >= 0x20 && ch < 0x7F) ? (int)ch : '?', f);
    }
}

/* 1 if s contains only printable non-whitespace ASCII characters. */
static int valid_token(const char *s, size_t len)
{
    size_t i;
    unsigned char ch;

    for (i = 0; i < len; i++) {
        ch = (unsigned char)s[i];
        if (ch <= 0x20 || ch >= 0x7F) {
            return 0;
        }
    }
    return len > 0;
}

/* One line on stderr: "pqpipe: host:port: message". */
static int die(int status, const char *msg, const char *detail)
{
    fputs(PROG ": ", stderr);
    if (g_host != NULL) {
        fputs_safe(g_host, stderr);
        fputc(':', stderr);
        fputs_safe(g_port, stderr);
        fputs(": ", stderr);
    }
    fputs_safe(msg, stderr);
    if (detail != NULL) {
        fputs(": ", stderr);
        fputs_safe(detail, stderr);
    }
    fputc('\n', stderr);
    return status;
}

static int tls_die(int err)
{
    char msg[96];

    if (err <= PQPIPE_E_ALERT) {
        snprintf(msg, sizeof(msg), "server sent fatal alert %d (%s)",
                 PQPIPE_E_ALERT - err, pqpipe_alert_name(PQPIPE_E_ALERT - err));
        return die(1, msg, NULL);
    }
    return die(1, pqpipe_strerror(err), NULL);
}

/* ------------------------------------------------------------------ */
/* Sockets                                                             */
/* ------------------------------------------------------------------ */

static void deadline_set(long sec)
{
    if (sec <= 0) {
        g_has_deadline = 0;
        return;
    }
    gettimeofday(&g_deadline, NULL);
    g_deadline.tv_sec += sec;
    g_timeout_sec = sec;
    g_has_deadline = 1;
}

/* Remaining time until g_deadline in *rem; returns 1 if > 0, 0 if expired. */
static int deadline_rem(struct timeval *rem)
{
    struct timeval now;

    gettimeofday(&now, NULL);
    if (now.tv_sec > g_deadline.tv_sec
        || (now.tv_sec == g_deadline.tv_sec
            && now.tv_usec >= g_deadline.tv_usec)) {
        return 0;
    }
    rem->tv_sec = g_deadline.tv_sec - now.tv_sec;
    rem->tv_usec = g_deadline.tv_usec - now.tv_usec;
    if (rem->tv_usec < 0) {
        rem->tv_sec--;
        rem->tv_usec += 1000000L;
    }
    if (rem->tv_sec > g_timeout_sec) {
        /* Guard against backward wall-clock steps. */
        g_deadline.tv_sec = now.tv_sec + g_timeout_sec;
        g_deadline.tv_usec = now.tv_usec;
        rem->tv_sec = g_timeout_sec;
        rem->tv_usec = 0;
    }
    return 1;
}

/* Wait for fd readiness. Returns 0 ready, -1 error (ETIMEDOUT on deadline). */
static int wait_fd(int fd, int for_write, int use_deadline)
{
    fd_set s;
    struct timeval rem;
    int r;

    if (fd < 0 || fd >= FD_SETSIZE) {
        errno = EBADF;
        return -1;
    }
    for (;;) {
        if (use_deadline && !deadline_rem(&rem)) {
            errno = ETIMEDOUT;
            return -1;
        }
        FD_ZERO(&s);
        FD_SET(fd, &s);
        r = select(fd + 1, for_write ? NULL : &s, for_write ? &s : NULL,
                   NULL, use_deadline ? &rem : NULL);
        if (r > 0) {
            return 0;
        }
        if (r == 0) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int sock_rd(void *io, unsigned char *b, size_t n)
{
    struct timeval rem;
    ssize_t r;

    for (;;) {
        if (!g_nonblock && g_has_deadline && !deadline_rem(&rem)) {
            errno = ETIMEDOUT;
            return -1;
        }
        r = read(*(int *)io, b, n);
        if (r >= 0) {
            return (int)r;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!g_nonblock && g_has_deadline) {
                if (wait_fd(*(int *)io, 0, 1) != 0) {
                    return -1;
                }
                continue;
            }
            return PQPIPE_WOULDBLOCK;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

/*
 * Blocking write, also on the non-blocking relay socket. (While it waits
 * nothing is read, so a server that stops reading until we read would
 * stall a large upload; request/response protocols are fine.)
 */
static int sock_wr(void *io, const unsigned char *b, size_t n)
{
    struct timeval rem;
    ssize_t r;

    for (;;) {
        if (!g_nonblock && g_has_deadline && !deadline_rem(&rem)) {
            errno = ETIMEDOUT;
            return -1;
        }
        r = write(*(int *)io, b, n);
        if (r > 0) {
            return (int)r;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (g_nonblock) {
                if (wait_fd(*(int *)io, 1, 0) != 0) {
                    return -1;
                }
            } else if (g_has_deadline) {
                if (wait_fd(*(int *)io, 1, 1) != 0) {
                    return -1;
                }
            } else {
                return -1;
            }
        } else if (r == 0 || errno != EINTR) {
            return -1;
        }
    }
}

static int write_all(int fd, const unsigned char *p, size_t n)
{
    ssize_t r;

    while (n > 0) {
        r = write(fd, p, n);
        if (r < 0 && errno == EINTR) {
            continue;
        }
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_fd(fd, 1, 0) != 0) {
                return -1;
            }
            continue;
        }
        if (r <= 0) {
            return -1;
        }
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

/* 1 if s is an IPv4 or IPv6 address literal (not valid as SNI). */
static int is_ip_literal(const char *s)
{
    size_t i;

    if (strchr(s, ':') != NULL) {
        return 1;
    }
    for (i = 0; s[i] != '\0'; i++) {
        if ((s[i] < '0' || s[i] > '9') && s[i] != '.') {
            return 0;
        }
    }
    return i > 0;
}

/* Connect fd to sa, enforcing g_deadline via non-blocking connect + select. */
static int connect_fd(int fd, const struct sockaddr *sa, socklen_t salen)
{
    struct timeval rem;
    socklen_t slen;
    int flags, soerr, r;

    if (!g_has_deadline) {
        return connect(fd, sa, salen);
    }
    if (!deadline_rem(&rem)) {
        errno = ETIMEDOUT;
        return -1;
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    r = connect(fd, sa, salen);
    if (r == 0) {
        return 0;
    }
    if (errno != EINPROGRESS && errno != EINTR) {
        return -1;
    }
    if (wait_fd(fd, 1, 1) != 0) {
        return -1;
    }
    soerr = 0;
    slen = (socklen_t)sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0) {
        return -1;
    }
    if (soerr != 0) {
        errno = soerr;
        return -1;
    }
    return 0;
}

/* Connected TCP socket, or -1 (message printed). addr: printable peer. */
static int tcp_connect(const char *host, const char *port,
                       char *addr, size_t addr_size)
{
    struct timeval rem;
    int fd, err;
#ifdef PQPIPE_HAVE_GETADDRINFO
    struct addrinfo hints, *ai, *a;

    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    err = getaddrinfo(host, port, &hints, &ai);
    if (err != 0) {
        die(1, "cannot resolve host", gai_strerror(err));
        return -1;
    }
    fd = -1;
    err = 0;
    for (a = ai; a != NULL && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd >= FD_SETSIZE) {
            err = EMFILE;
            close(fd);
            fd = -1;
            break;
        }
        if (fd >= 0 && connect_fd(fd, a->ai_addr, a->ai_addrlen) != 0) {
            err = errno;
            close(fd);
            fd = -1;
            if (g_has_deadline && !deadline_rem(&rem)) {
                break;
            }
        }
        if (fd >= 0 && getnameinfo(a->ai_addr, a->ai_addrlen, addr,
                                   (socklen_t)addr_size, NULL, 0,
                                   NI_NUMERICHOST) != 0) {
            addr[0] = '\0';
        }
    }
    freeaddrinfo(ai);
#else
    struct hostent *he;
    struct sockaddr_in sa;
    int i;

    he = gethostbyname(host);
    if (he == NULL || he->h_addrtype != AF_INET || he->h_length != 4) {
        die(1, "cannot resolve host", NULL);
        return -1;
    }
    fd = -1;
    err = 0;
    for (i = 0; he->h_addr_list[i] != NULL && fd < 0; i++) {
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((unsigned short)atoi(port));
        memcpy(&sa.sin_addr, he->h_addr_list[i], 4);
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= FD_SETSIZE) {
            err = EMFILE;
            close(fd);
            fd = -1;
            break;
        }
        if (fd >= 0
            && connect_fd(fd, (struct sockaddr *)&sa, (socklen_t)sizeof(sa)) != 0) {
            err = errno;
            close(fd);
            fd = -1;
            if (g_has_deadline && !deadline_rem(&rem)) {
                break;
            }
        }
        if (fd >= 0) {
            strncpy(addr, inet_ntoa(sa.sin_addr), addr_size - 1);
            addr[addr_size - 1] = '\0';
        }
    }
#endif
    if (fd < 0) {
        die(1, "cannot connect", err != 0 ? strerror(err) : NULL);
    }
    return fd;
}

/* ------------------------------------------------------------------ */
/* Relay                                                               */
/* ------------------------------------------------------------------ */

static int relay(int fd, int verbose, int strict_close)
{
    fd_set rs;
    int in_open, r, flags;
    ssize_t n;

    if (fd < 0 || fd >= FD_SETSIZE) {
        return die(1, "select failed", strerror(EMFILE));
    }
    flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return die(1, "cannot configure socket", strerror(errno));
    }
    g_nonblock = 1;
    in_open = 1;
    for (;;) {
        /* Everything the server has sent so far (until it would block). */
        for (;;) {
            r = pqpipe_read(&g_conn, g_buf, sizeof(g_buf));
            if (r > 0) {
                if (write_all(1, g_buf, (size_t)r) != 0) {
                    r = errno;
                    pqpipe_close_notify(&g_conn);
                    /* EPIPE: the reader went away (| head); nothing to say */
                    return r == EPIPE ? 1
                         : die(1, "write to stdout failed", strerror(r));
                }
                continue;
            }
            if (r == 0) {
                pqpipe_close_notify(&g_conn);
                if (verbose) {
                    fprintf(stderr, "%s: closed by the server (close_notify)\n",
                            PROG);
                }
                return 0;
            }
            if (r == PQPIPE_E_EOF && g_conn.wclosed && !strict_close) {
                /*
                 * After our close_notify, Cloudflare, Google and others
                 * close TCP without their own. Not authenticated: the
                 * application protocol's framing has to catch truncation.
                 */
                if (verbose) {
                    fprintf(stderr, "%s: closed by the server (TCP close "
                            "after our close_notify)\n", PROG);
                }
                return 0;
            }
            if (r != PQPIPE_E_WANT) {
                return tls_die(r);
            }
            break;
        }
        FD_ZERO(&rs);
        FD_SET(fd, &rs);
        if (in_open) {
            FD_SET(0, &rs);
        }
        if (select(fd + 1, &rs, NULL, NULL, NULL) < 0) {
            if (errno == EINTR) {
                continue;
            }
            return die(1, "select failed", strerror(errno));
        }
        if (in_open && FD_ISSET(0, &rs)) {
            n = read(0, g_buf, sizeof(g_buf));
            if (n > 0) {
                r = pqpipe_write(&g_conn, g_buf, (size_t)n);
                if (r == 0) {
                    r = pqpipe_flush(&g_conn);
                }
                if (r != 0) {
                    return tls_die(r);
                }
            } else if (n == 0) {
                /* End of input: TLS half-close, keep reading. */
                in_open = 0;
                r = pqpipe_close_notify(&g_conn);
                if (r != 0) {
                    return tls_die(r);
                }
            } else if (errno != EINTR) {
                r = errno;
                pqpipe_close_notify(&g_conn);
                return die(1, "read from stdin failed", strerror(r));
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                                */
/* ------------------------------------------------------------------ */

static long parse_uint(const char *s, long lo, long hi)
{
    size_t len;
    long v;

    len = strlen(s);
    if (len == 0 || len > 5 || strspn(s, "0123456789") != len) {
        return -1;
    }
    v = atol(s);
    return (v >= lo && v <= hi) ? v : -1;
}

int main(int argc, char **argv)
{
    static char host[256], addr[64];
    const char *ca_file, *name, *arg, *p;
    char err[300];
    pqpipe_trust *trust;
    pqpipe_info *in;
    int verbose, strict_close, use_system_ca, fd, r, i;
    unsigned hs_flags;
    long port, timeout;
    size_t hl;

    verbose = 0;
    strict_close = 0;
    use_system_ca = 0;
    hs_flags = 0u;
    timeout = 0;
    ca_file = getenv("PQPIPE_CA_FILE");
    name = NULL;
    arg = NULL;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i], "-s") == 0) {
            strict_close = 1;
        } else if (strcmp(argv[i], "-P") == 0) {
            hs_flags |= PQPIPE_F_STRICT_GROUPS;
        } else if (strcmp(argv[i], "-S") == 0) {
            use_system_ca = 1;
        } else if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            timeout = parse_uint(argv[++i], 1, 3600);
            if (timeout < 0) {
                return die(2, "bad timeout", argv[i]);
            }
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            ca_file = argv[++i];
        } else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            name = argv[++i];
        } else if (strcmp(argv[i], "-V") == 0) {
            puts("pqpipe " PQPIPE_VERSION);
            return 0;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else if (argv[i][0] == '-' || arg != NULL) {
            usage();
            return 2;
        } else {
            arg = argv[i];
        }
    }
    if (arg == NULL) {
        usage();
        return 2;
    }

    /* host[:port], [v6addr]:port */
    p = NULL;
    if (arg[0] == '[') {
        p = strchr(arg, ']');
        if (p == NULL || (p[1] != '\0' && p[1] != ':')) {
            return die(2, "bad address", arg);
        }
        hl = (size_t)(p - arg - 1);
        arg++;
        p = p[1] == ':' ? p + 2 : NULL;
    } else {
        p = strchr(arg, ':');
        if (p != NULL && strchr(p + 1, ':') != NULL) {
            p = NULL;                       /* bare IPv6 address */
        }
        hl = p != NULL ? (size_t)(p - arg) : strlen(arg);
        p = p != NULL ? p + 1 : NULL;
    }
    if (hl == 0 || hl >= sizeof(host) || !valid_token(arg, hl)) {
        return die(2, "bad host name", NULL);
    }
    memcpy(host, arg, hl);
    host[hl] = '\0';
    g_port = "443";
    if (p != NULL) {
        port = parse_uint(p, 1, 65535);
        if (port < 0) {
            return die(2, "bad port", p);
        }
        g_port = p;
    }
    if (name == NULL) {
        if (is_ip_literal(host)) {
            return die(2, "host is an IP address; give the certificate's "
                       "DNS name with -n", host);
        }
        name = host;
    }
    if (name[0] == '\0' || strlen(name) > 253
        || !valid_token(name, strlen(name))) {
        return die(2, "bad server name (1 to 253 characters)", NULL);
    }

    trust = pqpipe_trust_new(1);
    if (trust == NULL) {
        return die(2, "out of memory", NULL);
    }
    if (use_system_ca
        && pqpipe_trust_add_system(trust, err, sizeof(err)) < 0) {
        pqpipe_trust_free(trust);
        return die(2, err, NULL);
    }
    if (ca_file != NULL && ca_file[0] != '\0'
        && pqpipe_trust_add_pem_file(trust, ca_file, err, sizeof(err)) < 0) {
        pqpipe_trust_free(trust);
        return die(2, err, NULL);
    }

    signal(SIGPIPE, SIG_IGN);
    g_host = host;
    deadline_set(timeout);
    fd = tcp_connect(host, g_port, addr, sizeof(addr));
    if (fd < 0) {
        pqpipe_trust_free(trust);
        return 1;
    }
    r = pqpipe_handshake_opts(&g_conn, name, sock_rd, sock_wr, &fd, trust,
                              time(NULL), hs_flags);
    if (r != 0) {
        pqpipe_zero(&g_conn);
        close(fd);
        pqpipe_trust_free(trust);
        return tls_die(r);
    }
    deadline_set(0);                        /* handshake done: clear deadline */
    if (verbose) {
        in = &g_conn.info;
        fprintf(stderr, "%s: connected to %s:%s (%s), name %s\n", PROG, host,
                g_port, addr, name);
        fprintf(stderr, "%s: TLS 1.3, %s, group %s (0x%04x)\n", PROG,
                pqpipe_cipher_name(in->cipher), pqpipe_group_name(in->group),
                in->group);
        fprintf(stderr, "%s: chain: %u certificates sent, %u verified up to "
                "anchor \"%s\"; leaf %s%u, signature %s\n", PROG,
                in->chain_len, in->path_len, in->anchor_cn,
                (in->sig_scheme == 0x0804 || in->sig_scheme == 0x0805)
                ? "RSA " : "ECDSA P-",
                in->leaf_bits, pqpipe_sig_name(in->sig_scheme));
    }
    r = relay(fd, verbose, strict_close);
    pqpipe_zero(&g_conn);
    close(fd);
    pqpipe_trust_free(trust);
    return r;
}
