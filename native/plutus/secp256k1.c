// libsecp256k1 as scripts/plutus.sh unpacks it in .secp256k1, compiled as one unit. Nothing of
// it is part of the ABI of the library. The system headers keep their visibility.
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma GCC visibility push(hidden)
#define SECP256K1_API __attribute__((visibility("hidden")))
#define SECP256K1_API_VAR extern __attribute__((visibility("hidden")))
#include "src/secp256k1.c"
#include "src/precomputed_ecmult.c"
#include "src/precomputed_ecmult_gen.c"
