/* Test-only wall clock that a test can correct while the process runs: clock_gettime()
 * moves CLOCK_REALTIME and its coarse form by the signed number of seconds in the shared
 * file $LAB_CLOCK. Monotonic clocks and the host clock stay. gettimeofday() and time()
 * stay too: RocksDB turns them into wait deadlines that the kernel checks against the
 * host clock. Never link this file into a release. */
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
static const volatile int64_t *offset;

__attribute__((constructor)) static void init_lab(void) {
    const char *path = getenv("LAB_CLOCK");
    int fd = path ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    void *shared = fd < 0 ? MAP_FAILED : mmap(NULL, sizeof *offset, PROT_READ, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED) _exit(125);
    close(fd);
    offset = shared;
    system_clock = dlsym(RTLD_NEXT, "clock_gettime");
    if (!system_clock) _exit(125);
}

int clock_gettime(clockid_t id, struct timespec *t) {
    /* A loader or library can ask the time before init_lab. */
    if (!system_clock) return (int)syscall(SYS_clock_gettime, id, t);
    int status = system_clock(id, t);
    if (status == 0 && (id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE))
        t->tv_sec += *offset;
    return status;
}
