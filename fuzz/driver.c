/*
 * driver.c - Portable stand-in for libFuzzer
 *
 * Links with any fuzz target (LLVMFuzzerTestOneInput) on any compiler, so
 * the targets also run where libFuzzer is missing (GCC, Apple clang, old
 * toolchains). It
 *   1. runs every file given on the command line (directories: every file
 *      in them) once, as a regression test, then
 *   2. with -runs=N or -max_total_time=S, mutates those inputs at random.
 *      When the targets are built with -fsanitize-coverage=trace-pc (GCC
 *      and clang), inputs that reach new code are kept and mutated further,
 *      like a tiny AFL; without it the loop is blind but still useful.
 *
 * Flags (libFuzzer spelling, so make fuzz-run passes the same ones):
 *   -runs=N  -max_total_time=S  -max_len=N  -seed=N  -timeout=S
 *   -dict=FILE (libFuzzer/AFL dictionary)  -artifact_prefix=PATH
 *   -print_final_stats=1 (accepted, always on)
 *
 * A crash (sanitizer report, abort, signal) or a hang (-timeout, default
 * 25 s) writes the input to <artifact_prefix>crash-<hash> or timeout-<hash>
 * before the process dies. Re-run that file to reproduce.
 *
 * Test code only; plain C with POSIX, no stdint.
 */

#include "fuzz.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>

/* ------------------------------------------------------------------ */
/* Coverage (GCC/clang -fsanitize-coverage=trace-pc)                   */
/* ------------------------------------------------------------------ */

#define COV_BITS 65536
static unsigned char g_cov_run[COV_BITS];   /* this execution */
static unsigned char g_cov_seen[COV_BITS];  /* bucketed hit counts seen so far */
static unsigned long g_prev_loc;
static unsigned long g_cov_total;           /* distinct (edge, bucket) pairs */
static int g_cov_used;

void __sanitizer_cov_trace_pc(void);

void __sanitizer_cov_trace_pc(void)
{
    unsigned long loc = (unsigned long)__builtin_return_address(0);

    loc = (loc ^ (loc >> 16)) * 0x45d9f3bUL;
    loc = (loc ^ (loc >> 16)) & (COV_BITS - 1);
    g_cov_run[(loc ^ g_prev_loc) & (COV_BITS - 1)]++;    /* AFL-style edge */
    g_prev_loc = loc >> 1;
    g_cov_used = 1;
}

static unsigned char bucket(unsigned char n)
{
    if (n == 0) return 0;
    if (n == 1) return 1;
    if (n == 2) return 2;
    if (n == 3) return 4;
    if (n < 8) return 8;
    if (n < 16) return 16;
    if (n < 32) return 32;
    if (n < 128) return 64;
    return 128;
}

/* Fold this run into the global map; returns 1 if anything was new. */
static int cov_merge(void)
{
    size_t i;
    unsigned char b;
    int fresh = 0;

    for (i = 0; i < COV_BITS; i++) {
        if (g_cov_run[i] == 0) continue;
        b = bucket(g_cov_run[i]);
        if ((g_cov_seen[i] & b) == 0) {
            g_cov_seen[i] |= b;
            g_cov_total++;
            fresh = 1;
        }
        g_cov_run[i] = 0;
    }
    g_prev_loc = 0;
    return fresh;
}

/* ------------------------------------------------------------------ */
/* Crash artifacts                                                     */
/* ------------------------------------------------------------------ */

static const unsigned char *g_cur;
static size_t g_cur_len;
static const char *g_prefix = "";

static void save_current(const char *kind)
{
    char path[1024];
    int fd;
    size_t off;
    ssize_t n;

    if (g_cur == NULL) return;
    snprintf(path, sizeof(path), "%s%s-%08lx", g_prefix, kind,
             fuzz_hash(g_cur, g_cur_len));
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    for (off = 0; off < g_cur_len; off += (size_t)n) {
        n = write(fd, g_cur + off, g_cur_len - off);
        if (n <= 0) break;
    }
    close(fd);
    fprintf(stderr, "==FUZZ== input (%lu bytes) saved to %s\n",
            (unsigned long)g_cur_len, path);
}

static void on_death(void)
{
    save_current("crash");
}

static void on_signal(int sig)
{
    save_current(sig == SIGALRM ? "timeout" : "crash");
    if (sig == SIGALRM) {
        /* -timeout, or fuzz/run.sh's watchdog (maybe outside any input) */
        fprintf(stderr, g_cur != NULL ? "==FUZZ== timeout: one input ran too long\n"
                                      : "==FUZZ== SIGALRM outside an input\n");
        _exit(70);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

#if defined(__SANITIZE_ADDRESS__)
#define HAVE_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HAVE_SANITIZER 1
#endif
#endif

#ifdef HAVE_SANITIZER
void __sanitizer_set_death_callback(void (*cb)(void));
#endif

static void install_handlers(void)
{
#ifdef HAVE_SANITIZER
    __sanitizer_set_death_callback(on_death);
#else
    (void)on_death;
#endif
    signal(SIGSEGV, on_signal);
    signal(SIGBUS, on_signal);
    signal(SIGABRT, on_signal);
    signal(SIGFPE, on_signal);
    signal(SIGILL, on_signal);
    signal(SIGALRM, on_signal);
}

/* ------------------------------------------------------------------ */
/* Corpus                                                              */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char *data;
    size_t len;
} unit_t;

static unit_t *g_units;
static size_t g_nunits;
static size_t g_cap_units;

static unit_t *g_dict;
static size_t g_ndict;
static size_t g_cap_dict;

static void push(unit_t **arr, size_t *n, size_t *cap, const unsigned char *d, size_t len)
{
    unit_t *a;

    if (*n == *cap) {
        *cap = *cap ? *cap * 2 : 64;
        a = (unit_t *)realloc(*arr, *cap * sizeof(unit_t));
        if (a == NULL) fuzz_fail("out of memory");
        *arr = a;
    }
    (*arr)[*n].data = fuzz_dup(d, len);
    (*arr)[*n].len = len;
    (*n)++;
}

static int read_file(const char *path, unsigned char **out, size_t *len)
{
    FILE *f;
    unsigned char *buf = NULL;
    size_t cap = 0;
    size_t n = 0;
    size_t got;

    f = fopen(path, "rb");
    if (f == NULL) return -1;
    for (;;) {
        if (n == cap) {
            cap = cap ? cap * 2 : 4096;
            buf = (unsigned char *)realloc(buf, cap);
            if (buf == NULL) fuzz_fail("out of memory");
        }
        got = fread(buf + n, 1, cap - n, f);
        if (got == 0) break;
        n += got;
    }
    fclose(f);
    *out = buf;
    *len = n;
    return 0;
}

static void run_one(const unsigned char *data, size_t len, unsigned timeout)
{
    unsigned char *copy = fuzz_dup(data, len);  /* exact size: over-reads trap */

    g_cur = copy;
    g_cur_len = len;
    if (timeout) alarm(timeout);
    LLVMFuzzerTestOneInput(copy, len);
    if (timeout) alarm(0);
    g_cur = NULL;
    free(copy);
}

static void add_path(const char *path, unsigned timeout, unsigned long *nfiles)
{
    struct stat st;
    DIR *d;
    struct dirent *e;
    char full[4096];
    unsigned char *buf;
    size_t len;

    if (stat(path, &st) != 0) {
        fprintf(stderr, "==FUZZ== cannot read %s: %s\n", path, strerror(errno));
        return;
    }
    if (S_ISDIR(st.st_mode)) {
        d = opendir(path);
        if (d == NULL) return;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.') continue;
            snprintf(full, sizeof(full), "%s/%s", path, e->d_name);
            if (stat(full, &st) == 0 && S_ISREG(st.st_mode)) {
                add_path(full, timeout, nfiles);
            }
        }
        closedir(d);
        return;
    }
    if (read_file(path, &buf, &len) != 0) return;
    run_one(buf, len, timeout);
    cov_merge();
    push(&g_units, &g_nunits, &g_cap_units, buf, len);
    free(buf);
    (*nfiles)++;
}

/* libFuzzer/AFL dictionary: lines like  name="value"  with \\ \" \xNN escapes. */
static void load_dict(const char *path)
{
    unsigned char *buf;
    size_t len;
    size_t i;
    unsigned char tok[256];
    size_t n;
    int in;
    int hi;
    int lo;

    if (read_file(path, &buf, &len) != 0) {
        fprintf(stderr, "==FUZZ== cannot read dictionary %s\n", path);
        return;
    }
    in = 0;
    n = 0;
    for (i = 0; i < len; i++) {
        if (!in) {
            if (buf[i] == '#') {
                while (i < len && buf[i] != '\n') i++;
            } else if (buf[i] == '"') {
                in = 1;
                n = 0;
            }
            continue;
        }
        if (buf[i] == '"') {
            if (n > 0) push(&g_dict, &g_ndict, &g_cap_dict, tok, n);
            in = 0;
            continue;
        }
        if (buf[i] == '\\' && i + 1 < len) {
            i++;
            if (buf[i] == 'x' && i + 2 < len) {
                hi = buf[i + 1];
                lo = buf[i + 2];
                hi = hi <= '9' ? hi - '0' : (hi | 0x20) - 'a' + 10;
                lo = lo <= '9' ? lo - '0' : (lo | 0x20) - 'a' + 10;
                if (n < sizeof(tok)) tok[n++] = (unsigned char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        if (n < sizeof(tok)) tok[n++] = buf[i];
    }
    free(buf);
}

/* ------------------------------------------------------------------ */
/* Mutation                                                            */
/* ------------------------------------------------------------------ */

static const unsigned char INTERESTING[] = {
    0, 1, 0x7f, 0x80, 0xff, '\r', '\n', ' ', '\t', ':', '"', '{', '}', '[', ']',
    ',', '\\', '0', '9', 'a', 'f', 'F', '-', '*', '`', '|', '#', 0x1b, 0xc2, 0xe2
};

static size_t mutate(fuzz_rng_t *r, unsigned char *buf, size_t len, size_t max_len)
{
    unsigned long op;
    size_t pos;
    size_t n;
    size_t i;
    const unit_t *u;
    int rounds;

    rounds = 1 + (int)fuzz_rng_below(r, 4);
    while (rounds-- > 0) {
        op = fuzz_rng_below(r, len ? 11 : 3);
        switch (op) {
        case 0:                         /* insert a dictionary token */
        case 1:
            if (g_ndict == 0) break;
            u = &g_dict[fuzz_rng_below(r, g_ndict)];
            if (len + u->len > max_len) break;
            pos = fuzz_rng_below(r, len + 1);
            memmove(buf + pos + u->len, buf + pos, len - pos);
            memcpy(buf + pos, u->data, u->len);
            len += u->len;
            break;
        case 2:                         /* insert interesting bytes */
            n = 1 + fuzz_rng_below(r, 4);
            if (len + n > max_len) break;
            pos = fuzz_rng_below(r, len + 1);
            memmove(buf + pos + n, buf + pos, len - pos);
            for (i = 0; i < n; i++) {
                buf[pos + i] = INTERESTING[fuzz_rng_below(r, sizeof(INTERESTING))];
            }
            len += n;
            break;
        case 3:                         /* flip a bit */
            pos = fuzz_rng_below(r, len);
            buf[pos] ^= (unsigned char)(1u << fuzz_rng_below(r, 8));
            break;
        case 4:                         /* random byte */
            buf[fuzz_rng_below(r, len)] = (unsigned char)fuzz_rng(r);
            break;
        case 5:                         /* interesting byte */
            buf[fuzz_rng_below(r, len)] = INTERESTING[fuzz_rng_below(r, sizeof(INTERESTING))];
            break;
        case 6:                         /* delete a range */
            pos = fuzz_rng_below(r, len);
            n = 1 + fuzz_rng_below(r, len - pos < 16 ? len - pos : 16);
            memmove(buf + pos, buf + pos + n, len - pos - n);
            len -= n;
            break;
        case 7:                         /* duplicate a range */
            pos = fuzz_rng_below(r, len);
            n = 1 + fuzz_rng_below(r, len - pos < 64 ? len - pos : 64);
            if (len + n > max_len) break;
            memmove(buf + pos + n, buf + pos, len - pos);
            len += n;
            break;
        case 8:                         /* overwrite with a dictionary token */
            if (g_ndict == 0) break;
            u = &g_dict[fuzz_rng_below(r, g_ndict)];
            if (u->len > len) break;
            pos = fuzz_rng_below(r, len - u->len + 1);
            memcpy(buf + pos, u->data, u->len);
            break;
        case 9:                         /* splice in part of another unit */
            u = &g_units[fuzz_rng_below(r, g_nunits)];
            if (u->len == 0) break;
            i = fuzz_rng_below(r, u->len);
            n = 1 + fuzz_rng_below(r, u->len - i);
            if (len + n > max_len) n = max_len - len;
            pos = fuzz_rng_below(r, len + 1);
            memmove(buf + pos + n, buf + pos, len - pos);
            memcpy(buf + pos, u->data + i, n);
            len += n;
            break;
        default:                        /* truncate */
            len = fuzz_rng_below(r, len + 1);
            break;
        }
    }
    return len;
}

/* ------------------------------------------------------------------ */

static double now_s(void)
{
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

static const char *flag(const char *arg, const char *name)
{
    size_t n = strlen(name);

    return strncmp(arg, name, n) == 0 && arg[n] == '=' ? arg + n + 1 : NULL;
}

int main(int argc, char **argv)
{
    long runs = -1;
    double max_time = 0;
    size_t max_len = 8192;
    unsigned long seed = 0;
    unsigned timeout = 25;
    unsigned long nfiles = 0;
    unsigned long execs = 0;
    unsigned long kept = 0;
    unsigned char *buf;
    size_t len;
    double t0;
    double t;
    double last_report;
    fuzz_rng_t rng;
    const unit_t *u;
    const char *v;
    int i;

    LLVMFuzzerInitialize(&argc, &argv);
    install_handlers();

    for (i = 1; i < argc; i++) {
        if (argv[i][0] != '-') continue;
        if ((v = flag(argv[i], "-runs")) != NULL) runs = atol(v);
        else if ((v = flag(argv[i], "-max_total_time")) != NULL) max_time = atof(v);
        else if ((v = flag(argv[i], "-max_len")) != NULL) max_len = (size_t)atol(v);
        else if ((v = flag(argv[i], "-seed")) != NULL) seed = (unsigned long)atol(v);
        else if ((v = flag(argv[i], "-timeout")) != NULL) timeout = (unsigned)atoi(v);
        else if ((v = flag(argv[i], "-dict")) != NULL) load_dict(v);
        else if ((v = flag(argv[i], "-artifact_prefix")) != NULL) g_prefix = v;
        else if (strcmp(argv[i], "-help=1") == 0 || strcmp(argv[i], "-h") == 0) {
            fprintf(stderr, "usage: %s [-runs=N] [-max_total_time=S] [-max_len=N] "
                    "[-seed=N] [-timeout=S] [-dict=FILE] [-artifact_prefix=P] "
                    "[file|dir ...]\n", argv[0]);
            return 0;
        }
        /* other libFuzzer flags are ignored */
    }

    t0 = now_s();
    for (i = 1; i < argc; i++) {
        if (argv[i][0] != '-') add_path(argv[i], timeout, &nfiles);
    }
    fprintf(stderr, "==FUZZ== %s: ran %lu corpus file(s), %lu dictionary token(s)%s\n",
            argv[0], nfiles, (unsigned long)g_ndict,
            g_cov_used ? "" : ", no coverage instrumentation (blind mutation)");

    if (runs == 0 || (runs < 0 && max_time <= 0)) return 0;

    if (g_nunits == 0) push(&g_units, &g_nunits, &g_cap_units, (const unsigned char *)"", 0);
    if (seed == 0) seed = (unsigned long)now_s() ^ ((unsigned long)getpid() << 16);
    fuzz_rng_seed(&rng, seed);
    fprintf(stderr, "==FUZZ== seed=%lu max_len=%lu\n", seed, (unsigned long)max_len);
    buf = (unsigned char *)malloc(max_len ? max_len : 1);
    if (buf == NULL) fuzz_fail("out of memory");

    t0 = now_s();
    last_report = t0;
    for (;;) {
        if (runs >= 0 && (long)execs >= runs) break;
        if ((execs & 63) == 0) {
            t = now_s();
            if (max_time > 0 && t - t0 >= max_time) break;
            if (t - last_report >= 10.0) {
                fprintf(stderr, "#%lu\tcov: %lu corp: %lu exec/s: %.0f\n", execs,
                        g_cov_total, (unsigned long)g_nunits, execs / (t - t0));
                last_report = t;
            }
        }
        u = &g_units[fuzz_rng_below(&rng, g_nunits)];
        len = u->len > max_len ? max_len : u->len;
        if (len) memcpy(buf, u->data, len);
        len = mutate(&rng, buf, len, max_len);
        run_one(buf, len, timeout);
        execs++;
        if (cov_merge()) {
            push(&g_units, &g_nunits, &g_cap_units, buf, len);
            kept++;
        }
    }
    t = now_s() - t0;
    fprintf(stderr, "==FUZZ== done: %lu execs in %.1f s (%.0f exec/s), cov %lu, "
            "corpus %lu (+%lu new)\n", execs, t, t > 0 ? execs / t : 0.0,
            g_cov_total, (unsigned long)g_nunits, kept);
    free(buf);
    return 0;
}
