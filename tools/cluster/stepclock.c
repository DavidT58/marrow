/* Test-only wall clock: CLOCK_REALTIME is the host clock plus the signed milliseconds in the
 * first eight bytes of the file that STEPCLOCK names. A harness moves them forward while the
 * process runs, so that each block of a recorded chain is new when it arrives. Monotonic
 * clocks, and so all timeouts, are not changed. Never link this file into a release. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int (*system_clock)(clockid_t, struct timespec *);
static const volatile int64_t *offset_ms;

__attribute__((constructor)) static void init_lab(void) {
    const char *path = getenv("STEPCLOCK");
    system_clock = dlsym(RTLD_NEXT, "clock_gettime");
    if (!system_clock || !path) _exit(125);
    int file = open(path, O_RDONLY);
    if (file < 0) _exit(125);
    void *map = mmap(NULL, sizeof *offset_ms, PROT_READ, MAP_SHARED, file, 0);
    close(file);
    if (map == MAP_FAILED) _exit(125);
    offset_ms = map;
}

int clock_gettime(clockid_t id, struct timespec *t) {
    /* A loader or library can ask the time before init_lab. */
    if (!system_clock) return (int)syscall(SYS_clock_gettime, id, t);
    int status = system_clock(id, t);
    if (status == 0 && offset_ms && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE)) {
        int64_t ns = t->tv_nsec + (*offset_ms % 1000) * 1000000;
        t->tv_sec += *offset_ms / 1000 + (ns >= 1000000000) - (ns < 0);
        t->tv_nsec = (ns + 1000000000) % 1000000000;
    }
    return status;
}
