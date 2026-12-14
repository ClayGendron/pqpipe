/*
 * spawn.c - use the pqpipe command from a C program
 *
 *   spawn PQPIPE HOST[:PORT] [PQPIPE-OPTION...]
 *
 * Starts PQPIPE -v [options] HOST[:PORT] with pipes for its stdin, stdout
 * and stderr, waits for the "TLS 1.3" line on its stderr (the handshake
 * is done), sends an HTTP GET, closes pqpipe's stdin (pqpipe then sends
 * close_notify), prints the reply and pqpipe's exit status. This is how
 * CodeOSX uses pqpipe.
 *
 *   cc -o spawn examples/spawn.c
 *   ./spawn /usr/local/bin/pqpipe example.com
 *
 * C89 with POSIX calls (pipe, fork, execv, waitpid).
 */

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *find_tls_line(const char *buf)
{
    const char *p, *nl;

    p = buf;
    while (*p != '\0') {
        nl = strchr(p, '\n');
        if (nl == NULL) {
            return NULL;
        }
        if (strncmp(p, "pqpipe: TLS 1.3, ", 17) == 0) {
            return p + 8;
        }
        p = nl + 1;
    }
    return NULL;
}

/*
 * Read pqpipe's stderr into buf until a complete line starts with
 * "pqpipe: TLS 1.3, " (returns 1) or stderr ends (returns 0: failed).
 */
static int wait_handshake(int fd, char *buf, size_t size)
{
    size_t len;
    ssize_t n;

    len = 0;
    buf[0] = '\0';
    for (;;) {
        if (find_tls_line(buf) != NULL) {
            return 1;
        }
        if (len + 1 >= size) {
            len = 0;                    /* a long line: forget it */
        }
        n = read(fd, buf + len, size - 1 - len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return 0;
        }
        len += (size_t)n;
        buf[len] = '\0';
    }
}

static int valid_host(const char *s, size_t len)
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

/* The last line of s (its trailing newline removed). */
static const char *last_line(char *s)
{
    size_t n;
    char *p;

    n = strlen(s);
    while (n > 0 && s[n - 1] == '\n') {
        s[--n] = '\0';
    }
    p = strrchr(s, '\n');
    return p != NULL ? p + 1 : s;
}

int main(int argc, char **argv)
{
    int in[2], out[2], err[2];
    char **args;
    char host[256], req[512], buf[4096], log[2048];
    const char *line, *hstart, *hend;
    pid_t pid;
    ssize_t n;
    size_t len;
    int i, status, rn;

    if (argc < 3) {
        fprintf(stderr, "usage: spawn PQPIPE HOST[:PORT] [PQPIPE-OPTION...]\n");
        return 2;
    }
    /* The Host header: HOST without :PORT (supports [v6]:port). */
    hstart = argv[2];
    if (hstart[0] == '[') {
        hend = strchr(hstart, ']');
        if (hend == NULL) {
            fprintf(stderr, "spawn: bad host\n");
            return 2;
        }
        len = (size_t)(hend - hstart + 1);
    } else {
        len = strcspn(hstart, ":");
    }
    if (len >= sizeof(host) || !valid_host(hstart, len)) {
        fprintf(stderr, "spawn: bad host\n");
        return 2;
    }
    memcpy(host, hstart, len);
    host[len] = '\0';

    /* argv for pqpipe: PQPIPE -v [options] HOST[:PORT] */
    args = (char **)malloc((size_t)(argc + 1) * sizeof(char *));
    if (args == NULL) {
        return 1;
    }
    args[0] = argv[1];
    args[1] = "-v";
    for (i = 3; i < argc; i++) {
        args[i - 1] = argv[i];
    }
    args[argc - 1] = argv[2];
    args[argc] = NULL;

    if (pipe(in) != 0 || pipe(out) != 0 || pipe(err) != 0) {
        perror("pipe");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);           /* pqpipe may exit before we write */
    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 1;
    }
    if (pid == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        dup2(err[1], 2);
        close(in[0]); close(in[1]);
        close(out[0]); close(out[1]);
        close(err[0]); close(err[1]);
        execv(args[0], args);
        perror(args[0]);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    close(err[1]);

    if (!wait_handshake(err[0], log, sizeof(log))) {
        waitpid(pid, &status, 0);
        fprintf(stderr, "spawn: pqpipe failed (exit %d): %s\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, last_line(log));
        return 1;
    }
    line = find_tls_line(log);
    fprintf(stderr, "spawn: handshake done: %.*s\n", (int)strcspn(line, "\n"), line);

    rn = snprintf(req, sizeof(req),
                  "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                  host);
    if (rn < 0 || (size_t)rn >= sizeof(req)
        || write(in[1], req, (size_t)rn) != (ssize_t)rn) {
        perror("write to pqpipe");
    }
    close(in[1]);                       /* end of input: pqpipe sends close_notify */

    while ((n = read(out[0], buf, sizeof(buf))) > 0
           || (n < 0 && errno == EINTR)) {
        if (n > 0) {
            fwrite(buf, 1, (size_t)n, stdout);
        }
    }
    fflush(stdout);
    n = read(err[0], log, sizeof(log) - 1);   /* pqpipe's last words, if any */
    log[n > 0 ? n : 0] = '\0';
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "spawn: pqpipe failed (exit %d): %s\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, last_line(log));
        return 1;
    }
    fprintf(stderr, "spawn: pqpipe exit 0: %s\n", last_line(log));
    return 0;
}
