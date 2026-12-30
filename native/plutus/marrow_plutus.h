/*
 * C ABI of libmarrow_plutus: single Plutus scripts, checked and evaluated by
 * plutigo with the ledger rules of the given language and protocol version.
 * The library loads libmarrow_plutus_go.so from its own directory on the first
 * call; keep the two files together.
 */
#ifndef MARROW_PLUTUS_H
#define MARROW_PLUTUS_H

#include <stddef.h>
#include <stdint.h>

enum {
    MARROW_PLUTUS_OK = 0,               /* succeeded within the budget */
    MARROW_PLUTUS_BUDGET_EXHAUSTED = 1, /* cpu or memory budget overdrawn */
    MARROW_PLUTUS_SCRIPT_FAILURE = 2,   /* the script failed (phase 2) */
    MARROW_PLUTUS_BAD_COST_MODEL = 3,   /* cost model missing or invalid */
    MARROW_PLUTUS_INTERRUPTED = 4,      /* time limit: no verdict */
    MARROW_PLUTUS_MALFORMED_INPUT = 5,  /* bad call, arguments or program */
    MARROW_PLUTUS_ENGINE_FAULT = 6,     /* cannot decide: no verdict */
};

/* Results of marrow_plutus_well_formed. */
enum {
    MARROW_PLUTUS_WELL_FORMED = 0,      /* the ledger admits the script */
    MARROW_PLUTUS_MALFORMED_SCRIPT = 1, /* the ledger refuses the script */
    MARROW_PLUTUS_UNDECIDED = 2,        /* local fault or limit: no verdict */
};

/* cgo exports cannot spell const; this typedef keeps the generated prototype
 * equal to the one below, so the compiler checks the export against it. */
typedef const uint8_t marrow_plutus_byte;

/*
 * language        1, 2, 3 = PlutusV1, PlutusV2, PlutusV3
 * protocol_major  enacted protocol major version; newer than 11 is refused
 *                 with ENGINE_FAULT
 * program         FLAT De Bruijn program, without the CBOR bytestring wrapper
 * arguments       CBOR array of Data, applied in order (0x80 = none); Data
 *                 bytestrings longer than 64 bytes must be chunked
 * costs           CBOR array of the protocol's cost model integers for the
 *                 language. No bytes means no model. In Conway an empty
 *                 array is a model with all costs missing. Missing trailing
 *                 parameters cost the maximum, not a default.
 * cpu, memory     the redeemer's ExUnits
 * timeout_ms      wall-clock limit of the call; 0 = already canceled
 * used_cpu,       consumed budget on OK, BUDGET_EXHAUSTED and SCRIPT_FAILURE
 * used_memory     (limit minus remaining; above the limit when exhausted),
 *                 0 on every other status
 *
 * INTERRUPTED and ENGINE_FAULT are local faults, never proof that a script is
 * invalid. The library copies every input before use and keeps no pointer
 * into caller memory. It is safe to call from several threads.
 */
int32_t marrow_plutus_eval(
    uint32_t language,
    uint32_t protocol_major,
    const uint8_t *program, size_t program_len,
    const uint8_t *arguments, size_t arguments_len,
    const uint8_t *costs, size_t costs_len,
    int64_t cpu,
    int64_t memory,
    int64_t timeout_ms,
    int64_t *used_cpu,
    int64_t *used_memory);

/*
 * The ledger's phase-1 check of a script before it is stored, plutus-ledger-api
 * deserialiseScript: the language exists, the FLAT program decodes, and its
 * builtins and constants are allowed at protocol_major. Nothing is evaluated.
 *
 * language        1, 2, 3 = PlutusV1, PlutusV2, PlutusV3
 * protocol_major  enacted protocol major version; 0 or newer than 11 is
 *                 UNDECIDED
 * program         the FLAT program inside the script's CBOR byte string; the
 *                 caller checks that wrapper
 *
 * UNDECIDED is never proof that a script is invalid. The same call rules as
 * for marrow_plutus_eval apply.
 */
int32_t marrow_plutus_well_formed(
    uint32_t language,
    uint64_t protocol_major,
    const uint8_t *program, size_t program_len);

#endif
