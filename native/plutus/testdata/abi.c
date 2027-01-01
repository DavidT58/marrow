/* Calls libmarrow_plutus the way a C host does: see scripts/plutus.sh test.
 * With the argument "fault", the Go library beside the loader is testdata/fault. */
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "marrow_plutus.h"

/* (program 1.1.0 (con unit ())), FLAT encoded. */
static const uint8_t unit_program[] = {0x01, 0x01, 0x00, 0x49, 0x81};
static const uint8_t no_arguments[] = {0x80};
/* A CBOR array of 350 ones: every PlutusV3 cost, so each charge is 1/1. */
static uint8_t costs[3 + 350] = {0x99, 0x01, 0x5e};

static int failures;

static int32_t eval(const uint8_t *program, size_t program_len, size_t costs_len,
                    int64_t cpu, int64_t timeout_ms, int64_t *used_cpu, int64_t *used_memory) {
    return marrow_plutus_eval(MARROW_PLUTUS_RELEASE_1_71, 3, 11, program, program_len, no_arguments, sizeof no_arguments,
                              costs_len ? costs : NULL, costs_len, cpu, 10, timeout_ms,
                              used_cpu, used_memory);
}

static void expect(const char *name, int32_t status, int32_t want, int64_t cpu, int64_t memory,
                   int64_t want_units) {
    if (status != want || cpu != want_units || memory != want_units) {
        fprintf(stderr, "%s: status %d units %lld/%lld, want %d and %lld/%lld\n", name, status,
                (long long)cpu, (long long)memory, want, (long long)want_units,
                (long long)want_units);
        failures++;
    }
}

static void *repeat(void *result) {
    for (int i = 0; i < 100; i++) {
        int64_t cpu = -1, memory = -1;
        if (eval(unit_program, sizeof unit_program, sizeof costs, 10, 1000, &cpu, &memory) != 0 ||
            cpu != 2 || memory != 2) {
            *(int *)result = 1;
        }
    }
    return NULL;
}

/* A host that installs its own fault handler, as Blood does. A Go fault must
 * still come back as a status, and the host handler must not take it. */
static void host_fault(int signo) {
    (void)signo;
    static const char message[] = "the host handler took a Go fault\n";
    if (write(2, message, sizeof message - 1) > 0) {
        _exit(1);
    }
    _exit(2);
}

/* The stand-in Go library faults on every call; the process must survive it. */
static int fault_check(void) {
    struct sigaction host = {.sa_handler = host_fault, .sa_flags = SA_ONSTACK};
    if (sigaction(SIGSEGV, &host, NULL) != 0) {
        return 1;
    }
    for (int i = 0; i < 2; i++) {
        int64_t cpu = -1, memory = -1;
        int32_t status = eval(unit_program, sizeof unit_program, sizeof costs, 10, 1000, &cpu, &memory);
        expect("go fault", status, MARROW_PLUTUS_ENGINE_FAULT, cpu, memory, 0);
    }
    if (marrow_plutus_well_formed(MARROW_PLUTUS_RELEASE_1_71, 3, 11, unit_program,
                                  sizeof unit_program) != MARROW_PLUTUS_UNDECIDED) {
        fputs("go fault in the script check: not undecided\n", stderr);
        failures++;
    }
    if (failures) {
        return 1;
    }
    puts("marrow_plutus Go fault: status, not a host fault");
    return 0;
}

int main(int argc, char **argv) {
    int64_t cpu = -1, memory = -1;
    int32_t status;
    memset(costs + 3, 0x01, sizeof costs - 3);
    if (argc > 1 && strcmp(argv[1], "fault") == 0) {
        return fault_check();
    }

    status = eval(unit_program, sizeof unit_program, sizeof costs, 10, 1000, &cpu, &memory);
    expect("success", status, MARROW_PLUTUS_OK, cpu, memory, 2);
    status = eval(unit_program, sizeof unit_program, sizeof costs, 1, 1000, &cpu, &memory);
    expect("budget", status, MARROW_PLUTUS_BUDGET_EXHAUSTED, cpu, memory, 2);
    status = eval(unit_program, sizeof unit_program, 0, 10, 1000, &cpu, &memory);
    expect("no model", status, MARROW_PLUTUS_BAD_COST_MODEL, cpu, memory, 0);
    status = eval(unit_program, sizeof unit_program, sizeof costs, 10, 0, &cpu, &memory);
    expect("canceled", status, MARROW_PLUTUS_INTERRUPTED, cpu, memory, 0);
    status = eval(NULL, sizeof unit_program, sizeof costs, 10, 1000, &cpu, &memory);
    expect("null program", status, MARROW_PLUTUS_MALFORMED_INPUT, cpu, memory, 0);
    status = eval(unit_program, sizeof unit_program, sizeof costs, 10, 1000, NULL, &memory);
    expect("null out", status, MARROW_PLUTUS_MALFORMED_INPUT, 0, 0, 0);

    if (marrow_plutus_well_formed(1, 3, 11, unit_program, sizeof unit_program) !=
        MARROW_PLUTUS_UNDECIDED) {
        fputs("unknown release: a verdict\n", stderr);
        failures++;
    }

    /* (program 1.1.0 (con unit ())) without its filler bits is truncated. */
    const struct {
        const char *name;
        uint64_t protocol_major;
        const uint8_t *program;
        size_t program_len;
        int32_t want;
    } checks[] = {
        {"well formed", 11, unit_program, sizeof unit_program, MARROW_PLUTUS_WELL_FORMED},
        {"truncated", 11, unit_program, sizeof unit_program - 1, MARROW_PLUTUS_MALFORMED_SCRIPT},
        {"empty", 11, NULL, 0, MARROW_PLUTUS_MALFORMED_SCRIPT},
        {"null program", 11, NULL, sizeof unit_program, MARROW_PLUTUS_UNDECIDED},
        {"newer protocol", 12, unit_program, sizeof unit_program, MARROW_PLUTUS_UNDECIDED},
        {"64-bit protocol", UINT64_C(0x10000000b), unit_program, sizeof unit_program,
         MARROW_PLUTUS_UNDECIDED},
    };
    for (size_t i = 0; i < sizeof checks / sizeof checks[0]; i++) {
        int32_t got = marrow_plutus_well_formed(MARROW_PLUTUS_RELEASE_1_71, 3,
                                                checks[i].protocol_major, checks[i].program,
                                                checks[i].program_len);
        if (got != checks[i].want) {
            fprintf(stderr, "%s: script check %d, want %d\n", checks[i].name, got, checks[i].want);
            failures++;
        }
    }

    /* A job of the estimate queue reports its failed script. Its batch holds the parts of
     * (program 1.1.0 (error)) and of the costs, and a run of release 171, V3, protocol 11, a
     * budget, parts 0 and 1 and no arguments. */
    static const uint8_t error_part[] = {0x44, 0x01, 0x01, 0x00, 0x61};
    static const uint8_t run[] = {0x88, 0x18, 0xab, 0x03, 0x0b, 0x1a, 0x00, 0x0f, 0x42, 0x40,
                                  0x1a, 0x00, 0x0f, 0x42, 0x40, 0x00, 0x01, 0x80};
    uint8_t batch[sizeof error_part + 3 + sizeof costs + sizeof run];
    size_t at = 0;
    memcpy(batch + at, error_part, sizeof error_part);
    at += sizeof error_part;
    batch[at++] = 0x59;
    batch[at++] = sizeof costs >> 8;
    batch[at++] = sizeof costs & 0xff;
    memcpy(batch + at, costs, sizeof costs);
    at += sizeof costs;
    memcpy(batch + at, run, sizeof run);
    at += sizeof run;
    uint64_t job = marrow_plutus_job_start(batch, at, 16, MARROW_PLUTUS_QUEUE_ESTIMATE, 0);
    uint8_t report[1024];
    size_t len = 0;
    if (job == 0 || marrow_plutus_job_poll(job, 1) != MARROW_PLUTUS_JOB_DONE ||
        (len = marrow_plutus_job_report(job, 0, NULL, 0)) == 0 || len > sizeof report ||
        marrow_plutus_job_report(job, 0, report, sizeof report) != len || report[0] != 0x82) {
        fprintf(stderr, "job report: job %llu, %zu bytes\n", (unsigned long long)job, len);
        failures++;
    }
    marrow_plutus_job_end(job);

    /* Calls from threads that Go did not create, at the same time. */
    pthread_t threads[4];
    int failed[4] = {0};
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&threads[i], NULL, repeat, &failed[i]) != 0) {
            return 1;
        }
    }
    for (int i = 0; i < 4; i++) {
        pthread_join(threads[i], NULL);
        failures += failed[i];
    }
    if (failures) {
        return 1;
    }
    puts("marrow_plutus ABI: ok");
    return 0;
}
