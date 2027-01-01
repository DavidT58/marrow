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
    MARROW_PLUTUS_MALFORMED_INPUT = 5,  /* bad call or arguments */
    MARROW_PLUTUS_ENGINE_FAULT = 6,     /* cannot decide: no verdict */
};

/* The plutus release of a node, which fixes how a script decodes and runs. */
enum {
    MARROW_PLUTUS_RELEASE_1_36 = 136, /* cardano-node 10.1.4 */
    MARROW_PLUTUS_RELEASE_1_45 = 145, /* cardano-node 10.4.1 and 10.5.3 */
    MARROW_PLUTUS_RELEASE_1_71 = 171, /* cardano-node 11.2.4 */
};

/* Results of marrow_plutus_well_formed. */
enum {
    MARROW_PLUTUS_WELL_FORMED = 0,      /* the ledger admits the script */
    MARROW_PLUTUS_MALFORMED_SCRIPT = 1, /* the ledger refuses the script */
    MARROW_PLUTUS_UNDECIDED = 2,        /* bad call or local fault: no verdict */
};

/* cgo exports cannot spell const; this typedef keeps the generated prototype
 * equal to the one below, so the compiler checks the export against it. */
typedef const uint8_t marrow_plutus_byte;

/*
 * release         a MARROW_PLUTUS_RELEASE_* value
 * language        1, 2, 3 = PlutusV1, PlutusV2, PlutusV3
 * protocol_major  enacted protocol major version; newer than 11 is refused
 *                 with ENGINE_FAULT
 * program         FLAT De Bruijn program, without the CBOR bytestring wrapper.
 *                 As in the reference, a program that the release does not
 *                 decode, or does not run, is a SCRIPT_FAILURE.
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
    uint32_t release,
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
 * builtins, constants and bounds are allowed at protocol_major. Nothing is
 * evaluated. Every program is well formed or malformed; no limit of this
 * library decides.
 *
 * release         a MARROW_PLUTUS_RELEASE_* value
 * language        1, 2, 3 = PlutusV1, PlutusV2, PlutusV3
 * protocol_major  enacted protocol major version
 * program         the FLAT program inside the script's CBOR byte string; the
 *                 caller checks that wrapper
 *
 * UNDECIDED means an unknown release or language, an input that cannot be
 * copied, or a fault of this library. It is never proof that a script is
 * invalid. The same call rules as for marrow_plutus_eval apply.
 */
int32_t marrow_plutus_well_formed(
    uint32_t release,
    uint32_t language,
    uint64_t protocol_major,
    const uint8_t *program, size_t program_len);

/* Results of marrow_plutus_job_poll. */
enum {
    MARROW_PLUTUS_JOB_RUNNING = 0,
    MARROW_PLUTUS_JOB_DONE = 1,
    MARROW_PLUTUS_JOB_OVER = 2,    /* done: the scripts took more than the bound */
    MARROW_PLUTUS_JOB_UNKNOWN = 3,
};

/* The queues of jobs. Each has its own worker threads: two, and up to eight for
 * the blocks. */
enum {
    MARROW_PLUTUS_QUEUE_ESTIMATE = 0, /* at most 32 jobs wait */
    MARROW_PLUTUS_QUEUE_PENDING = 1,  /* the scripts of pending transactions */
    MARROW_PLUTUS_QUEUE_BLOCK = 2,    /* the scripts of the blocks that the ledger applies */
};

/* The quick_ms of a job of the pending queue that runs all its scripts in the
 * starting call, however long they take. */
#define MARROW_PLUTUS_IN_CALL UINT32_MAX

/*
 * Scripts that run in order on a worker thread of the library, so that the
 * caller does not wait. The jobs of one queue start in the order of arrival.
 *
 * batch           CBOR sequence of parts and runs, all of definite length. A
 *                 part is a byte string that several runs use, such as a
 *                 program, a cost model or the TxInfo of a language; the parts
 *                 are numbered from 0 in their order. A run is the array of
 *                 release, language, protocol_major, cpu, memory (the budget),
 *                 the part of its program, the part of its costs and the array
 *                 of its arguments, with the program and costs as
 *                 marrow_plutus_eval takes them. An argument is a byte string
 *                 that holds one Data item, the number of a part that holds
 *                 one, or the array of a constructor and its fields (at least
 *                 one). The runs of a job share what they decode of a part.
 * full_budgets    the scripts stop when together they take more than this many
 *                 times the budget of one
 * queue           a MARROW_PLUTUS_QUEUE_* value. A job of the pending or the
 *                 block queue whose batch has the bytes of a recent finished
 *                 pending one is done at once, with its verdicts.
 * quick_ms        a job of the pending queue first runs its scripts in this
 *                 call, for at most quick_ms and with at most 2 MiB of programs
 *                 to decode, and is done at once if they end; else a worker
 *                 runs them from the start. MARROW_PLUTUS_IN_CALL runs them
 *                 all in this call.
 *
 * The result is a job handle for the calls below, or 0 when too many jobs wait
 * or the batch does not read. End each job once.
 */
uint64_t marrow_plutus_job_start(const uint8_t *batch, size_t batch_len,
                                 uint64_t full_budgets, uint32_t queue,
                                 uint32_t quick_ms);

/* A MARROW_PLUTUS_JOB_* value; with wait != 0 the call first blocks until the
 * job is done. On a host of up to three processors, while it waits for a job of
 * the block queue, it runs waiting jobs of that queue itself. */
int32_t marrow_plutus_job_poll(uint64_t job, int32_t wait);

/* The verdict and units of script `index` of a done job, as
 * marrow_plutus_eval returns them. */
int32_t marrow_plutus_job_result(uint64_t job, uint64_t index,
                                 int64_t *used_cpu, int64_t *used_memory);

/*
 * The report of script `index` of a done job of the estimate queue whose
 * verdict is not OK: the CBOR array of the EvaluationError of plutus-ledger-api
 * as `show (pretty err)` writes it, and the array of the messages that the
 * script and its failed builtin logged, all UTF-8 text. Returns its length, 0
 * for a script without one, and copies it into report when capacity is at least
 * that length.
 */
size_t marrow_plutus_job_report(uint64_t job, uint64_t index, uint8_t *report, size_t capacity);

/* How long the scripts of a done job ran, in microseconds, but not in the call
 * that started it: by a worker or a waiting caller, or in an earlier job whose
 * verdicts it has. */
uint64_t marrow_plutus_job_micros(uint64_t job);

/* Stops the job and forgets it. */
void marrow_plutus_job_end(uint64_t job);

#endif
