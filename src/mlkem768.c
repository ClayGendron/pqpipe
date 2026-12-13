/*
 * mlkem768.c - the one translation unit that builds mlkem-native
 * (see mlkem768.h). Internal functions are static.
 *
 * mlkem-native's Keccak uses unsigned long long constants, so this file
 * is compiled with -Wno-long-long (the only exception in pqpipe).
 */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#include "mlkem768.h"
#include "mlkem/mlkem_native.c"
