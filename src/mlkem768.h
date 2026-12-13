/*
 * mlkem768.h - ML-KEM-768 from mlkem-native v2.1.0 (vendor/mlkem-native/,
 * vendored unmodified; see vendor/mlkem-native/VENDORED.txt). Portable C
 * backend only. Only the deterministic keypair and decapsulation are
 * compiled in: the TLS client is never an encapsulator, and draws its own
 * coins.
 */
#ifndef PQPIPE_MLKEM768_H
#define PQPIPE_MLKEM768_H

#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX pqpipe_mlkem768
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ENCAPS_API
#include "mlkem/mlkem_native.h"

#define MLKEM768_PK   1184      /* encapsulation key */
#define MLKEM768_SK   2400      /* decapsulation key */
#define MLKEM768_CT   1088
#define MLKEM768_SS   32

#endif /* PQPIPE_MLKEM768_H */
