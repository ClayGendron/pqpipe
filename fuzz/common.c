/*
 * common.c - Helpers shared by the fuzz targets (see fuzz.h)
 */

#include "fuzz.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void fuzz_fail(const char *fmt, ...)
{
    va_list ap;

    fflush(stdout);
    fprintf(stderr, "\n==FUZZ== oracle failure: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
    fflush(stderr);
    abort();
}

unsigned long fuzz_hash(const unsigned char *data, size_t size)
{
    unsigned long h = 2166136261UL;
    size_t i;

    for (i = 0; i < size; i++) {
        h ^= data[i];
        h = (h * 16777619UL) & 0xFFFFFFFFUL;
    }
    return h;
}

void fuzz_rng_seed(fuzz_rng_t *r, unsigned long seed)
{
    r->s = (seed & 0xFFFFFFFFUL) ? (seed & 0xFFFFFFFFUL) : 0x9E3779B9UL;
}

unsigned long fuzz_rng(fuzz_rng_t *r)
{
    unsigned long x = r->s;

    x ^= (x << 13) & 0xFFFFFFFFUL;
    x ^= x >> 17;
    x ^= (x << 5) & 0xFFFFFFFFUL;
    r->s = x;
    return x;
}

unsigned long fuzz_rng_below(fuzz_rng_t *r, unsigned long n)
{
    return n ? fuzz_rng(r) % n : 0;
}

void fuzz_split_init(fuzz_split_t *sp, int mode, unsigned long seed)
{
    sp->mode = mode;
    fuzz_rng_seed(&sp->rng, seed);
}

size_t fuzz_split_next(fuzz_split_t *sp, size_t left)
{
    unsigned long r;
    size_t n;

    switch (sp->mode) {
    case FUZZ_SPLIT_WHOLE:
        return left;
    case FUZZ_SPLIT_BYTES:
        return left ? 1 : 0;
    default:
        r = fuzz_rng_below(&sp->rng, 100);
        if (r < 3) {
            n = 0;                                  /* empty read/feed */
        } else if (r < 60) {
            n = 1 + fuzz_rng_below(&sp->rng, 8);
        } else if (r < 90) {
            n = 1 + fuzz_rng_below(&sp->rng, 64);
        } else {
            n = 1 + fuzz_rng_below(&sp->rng, 4096);
        }
        return n > left ? left : n;
    }
}

void fuzz_buf_init(fuzz_buf_t *b)
{
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void fuzz_buf_add(fuzz_buf_t *b, const void *data, size_t len)
{
    size_t cap;
    unsigned char *p;

    if (len == 0) return;
    if (b->len + len > b->cap) {
        cap = b->cap ? b->cap : 256;
        while (cap < b->len + len) cap *= 2;
        p = (unsigned char *)realloc(b->data, cap);
        if (p == NULL) fuzz_fail("out of memory");
        b->data = p;
        b->cap = cap;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
}

void fuzz_buf_adds(fuzz_buf_t *b, const char *s)
{
    fuzz_buf_add(b, s, strlen(s) + 1);       /* include the NUL as a separator */
}

void fuzz_buf_free(fuzz_buf_t *b)
{
    free(b->data);
    fuzz_buf_init(b);
}

int fuzz_buf_eq(const fuzz_buf_t *a, const fuzz_buf_t *b)
{
    return a->len == b->len && (a->len == 0 || memcmp(a->data, b->data, a->len) == 0);
}

unsigned char *fuzz_dup(const unsigned char *data, size_t size)
{
    unsigned char *p = (unsigned char *)malloc(size ? size : 1);

    if (p == NULL) fuzz_fail("out of memory");
    if (size) memcpy(p, data, size);
    return p;
}

char *fuzz_dupz(const unsigned char *data, size_t size)
{
    char *p = (char *)malloc(size + 1);

    if (p == NULL) fuzz_fail("out of memory");
    if (size) memcpy(p, data, size);
    p[size] = '\0';
    return p;
}
