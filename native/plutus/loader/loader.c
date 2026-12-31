/*
 * libmarrow_plutus.so: loads the Go evaluator, libmarrow_plutus_go.so, on the
 * first call instead of at program start.
 *
 * The Go runtime installs its fault handlers when its library is loaded, and it
 * forwards faults outside Go code to the handlers installed before it. A host
 * such as Blood installs its own SIGSEGV handler at program start. With the Go
 * library linked directly, that handler replaces Go's, and a nil dereference in
 * the evaluator kills the process instead of returning a status.
 */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>

#include "marrow_plutus.h"

static __typeof__(&marrow_plutus_eval) go_eval;
static __typeof__(&marrow_plutus_well_formed) go_well_formed;
static __typeof__(&marrow_plutus_estimate_start) go_estimate_start;
static __typeof__(&marrow_plutus_estimate_poll) go_estimate_poll;
static __typeof__(&marrow_plutus_estimate_result) go_estimate_result;
static __typeof__(&marrow_plutus_estimate_end) go_estimate_end;
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void load(void) {
    /* Found through the $ORIGIN run path of this library. It is never
     * unloaded: the Go runtime cannot be. */
    void *library = dlopen("libmarrow_plutus_go.so", RTLD_NOW | RTLD_LOCAL);
    if (library != NULL) {
        go_eval = (__typeof__(go_eval))dlsym(library, "marrow_plutus_go_eval");
        go_well_formed =
            (__typeof__(go_well_formed))dlsym(library, "marrow_plutus_go_well_formed");
        go_estimate_start =
            (__typeof__(go_estimate_start))dlsym(library, "marrow_plutus_go_estimate_start");
        go_estimate_poll =
            (__typeof__(go_estimate_poll))dlsym(library, "marrow_plutus_go_estimate_poll");
        go_estimate_result =
            (__typeof__(go_estimate_result))dlsym(library, "marrow_plutus_go_estimate_result");
        go_estimate_end =
            (__typeof__(go_estimate_end))dlsym(library, "marrow_plutus_go_estimate_end");
    }
    if (go_eval == NULL || go_well_formed == NULL) {
        fprintf(stderr, "marrow_plutus: cannot load the evaluator: %s\n", dlerror());
    }
}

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
    int64_t *used_memory)
{
    pthread_once(&once, load);
    if (go_eval == NULL) {
        if (used_cpu != NULL && used_memory != NULL) {
            *used_cpu = 0;
            *used_memory = 0;
        }
        return MARROW_PLUTUS_ENGINE_FAULT;
    }
    return go_eval(release, language, protocol_major, program, program_len, arguments, arguments_len,
                   costs, costs_len, cpu, memory, timeout_ms, used_cpu, used_memory);
}

int32_t marrow_plutus_well_formed(
    uint32_t release,
    uint32_t language,
    uint64_t protocol_major,
    const uint8_t *program, size_t program_len)
{
    pthread_once(&once, load);
    if (go_well_formed == NULL) {
        return MARROW_PLUTUS_UNDECIDED;
    }
    return go_well_formed(release, language, protocol_major, program, program_len);
}

uint64_t marrow_plutus_estimate_start(const uint8_t *batch, size_t batch_len,
                                      uint64_t full_budgets)
{
    pthread_once(&once, load);
    if (go_estimate_start == NULL) {
        return 0;
    }
    return go_estimate_start(batch, batch_len, full_budgets);
}

int32_t marrow_plutus_estimate_poll(uint64_t job, int32_t wait)
{
    pthread_once(&once, load);
    if (go_estimate_poll == NULL) {
        return MARROW_PLUTUS_JOB_UNKNOWN;
    }
    return go_estimate_poll(job, wait);
}

int32_t marrow_plutus_estimate_result(uint64_t job, uint64_t index,
                                      int64_t *used_cpu, int64_t *used_memory)
{
    pthread_once(&once, load);
    if (go_estimate_result == NULL) {
        return MARROW_PLUTUS_ENGINE_FAULT;
    }
    return go_estimate_result(job, index, used_cpu, used_memory);
}

void marrow_plutus_estimate_end(uint64_t job)
{
    pthread_once(&once, load);
    if (go_estimate_end != NULL) {
        go_estimate_end(job);
    }
}
