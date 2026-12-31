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
static pthread_once_t once = PTHREAD_ONCE_INIT;

static void load(void) {
    /* Found through the $ORIGIN run path of this library. It is never
     * unloaded: the Go runtime cannot be. */
    void *library = dlopen("libmarrow_plutus_go.so", RTLD_NOW | RTLD_LOCAL);
    if (library != NULL) {
        go_eval = (__typeof__(go_eval))dlsym(library, "marrow_plutus_go_eval");
        go_well_formed =
            (__typeof__(go_well_formed))dlsym(library, "marrow_plutus_go_well_formed");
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
