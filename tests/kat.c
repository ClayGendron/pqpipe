/*
 * kat.c - ML-KEM-768 known answers through pqpipe's own build of
 * mlkem-native (src/mlkem768.c: deterministic keypair + decapsulation
 * only, namespace pqpipe_mlkem768). The vectors are upstream's
 * test/test_vectors/expected_test_vectors.h.
 */
#include <stdio.h>
#include <string.h>
#include "mlkem768.h"
#include "expected_test_vectors.h"

int main(void)
{
    static unsigned char pk[MLKEM768_PK], sk[MLKEM768_SK], coins[64], ss[32],
                         ct[MLKEM768_CT];
    int bad;
    size_t i;

    bad = 0;
    memcpy(coins, test_vector_d, 32);
    memcpy(coins + 32, test_vector_z, 32);
    if (pqpipe_mlkem768_keypair_derand(pk, sk, coins) != 0) {
        bad |= 1;
    }
    if (memcmp(pk, test_vector_pk, sizeof(pk)) != 0
        || memcmp(sk, test_vector_sk, sizeof(sk)) != 0) {
        bad |= 2;
    }
    if (pqpipe_mlkem768_dec(ss, test_vector_ct, sk) != 0
        || memcmp(ss, test_vector_ss, 32) != 0) {
        bad |= 4;
    }
    /* Implicit rejection: every single-bit change of the ciphertext in
     * a few positions must give a different (pseudo-random) secret. */
    for (i = 0; i < sizeof(ct); i += 97) {
        memcpy(ct, test_vector_ct, sizeof(ct));
        ct[i] ^= 1;
        if (pqpipe_mlkem768_dec(ss, ct, sk) != 0
            || memcmp(ss, test_vector_ss, 32) == 0) {
            bad |= 8;
        }
    }
    printf("ML-KEM-768 KAT: keypair_derand %s, decaps %s, implicit rejection %s\n",
           (bad & 3) ? "FAIL" : "ok", (bad & 4) ? "FAIL" : "ok",
           (bad & 8) ? "FAIL" : "ok");
    return bad;
}
