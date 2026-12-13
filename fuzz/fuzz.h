/*
 * fuzz.h - Helpers shared by the fuzz targets
 *
 * Every target defines the libFuzzer entry point
 *     int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);
 * and is linked either with libFuzzer (clang -fsanitize=fuzzer) or with the
 * portable driver in driver.c. Test code only: never part of pqpipe itself.
 */

#ifndef FUZZ_H
#define FUZZ_H

#include <stddef.h>

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size);

/* Optional one-time setup (called by both engines before the first input). */
int LLVMFuzzerInitialize(int *argc, char ***argv);

/* Print a message and abort(): a failed oracle is reported like a crash. */
void fuzz_fail(const char *fmt, ...);

#define FUZZ_ASSERT(cond) \
    do { if (!(cond)) fuzz_fail("%s:%d: assertion failed: %s", __FILE__, __LINE__, #cond); } while (0)

/* FNV-1a, used to derive deterministic choices from the input itself. */
unsigned long fuzz_hash(const unsigned char *data, size_t size);

/* Small deterministic PRNG (xorshift32); the state must be non-zero. */
typedef struct {
    unsigned long s;
} fuzz_rng_t;

void fuzz_rng_seed(fuzz_rng_t *r, unsigned long seed);
unsigned long fuzz_rng(fuzz_rng_t *r);
unsigned long fuzz_rng_below(fuzz_rng_t *r, unsigned long n);   /* 0..n-1 */

/*
 * Chunking of a byte stream for the streaming parsers. Modes:
 *   FUZZ_SPLIT_WHOLE   one piece
 *   FUZZ_SPLIT_BYTES   one byte per piece
 *   FUZZ_SPLIT_RANDOM  random sizes (mostly small, sometimes large, rarely 0)
 * fuzz_split_next() returns the next piece length (0..left); the caller
 * stops when everything is consumed.
 */
#define FUZZ_SPLIT_WHOLE  0
#define FUZZ_SPLIT_BYTES  1
#define FUZZ_SPLIT_RANDOM 2
#define FUZZ_SPLIT_MODES  3

typedef struct {
    int mode;
    fuzz_rng_t rng;
} fuzz_split_t;

void fuzz_split_init(fuzz_split_t *sp, int mode, unsigned long seed);
size_t fuzz_split_next(fuzz_split_t *sp, size_t left);

/* Growable byte record used by oracles to compare runs. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} fuzz_buf_t;

void fuzz_buf_init(fuzz_buf_t *b);
void fuzz_buf_add(fuzz_buf_t *b, const void *data, size_t len);
void fuzz_buf_adds(fuzz_buf_t *b, const char *s);
void fuzz_buf_free(fuzz_buf_t *b);
int fuzz_buf_eq(const fuzz_buf_t *a, const fuzz_buf_t *b);

/* Exact-size heap copy (no NUL, so ASan sees any over-read). */
unsigned char *fuzz_dup(const unsigned char *data, size_t size);

/* Heap copy with a NUL appended. */
char *fuzz_dupz(const unsigned char *data, size_t size);

#endif /* FUZZ_H */
