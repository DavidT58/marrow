/* Test-only wall clock for a dynamically linked node reading a frozen chain.
 * No host clock setting or change to the node's consensus parameters. Never
 * link this file into a release. All deadlines still use the monotonic clock. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef LAB_UNIX_SECOND
#error "the lab must give the captured time"
#endif

static int (*system_clock)(clockid_t, struct timespec *);
static time_t offset;

__attribute__((constructor)) static void init_lab(void) {
    struct timespec t;
    system_clock = dlsym(RTLD_NEXT, "clock_gettime");
    if (!system_clock || system_clock(CLOCK_REALTIME, &t) != 0) _exit(125);
    offset = LAB_UNIX_SECOND - t.tv_sec;
}

int clock_gettime(clockid_t id, struct timespec *t) {
    /* A loader or library can ask the time before init_lab. */
    if (!system_clock) return (int)syscall(SYS_clock_gettime, id, t);
    int status = system_clock(id, t);
    if (status == 0 && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE))
        t->tv_sec += offset;
    return status;
}
