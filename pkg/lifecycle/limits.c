// The descriptor limit and the heap of the process: Blood has no getrlimit(2) and no mallopt(3) of
// its own.
#define _XOPEN_SOURCE 700
#include <malloc.h>
#include <stdint.h>
#include <sys/resource.h>

// Raises the soft limit of open descriptors to the hard one, and returns the soft limit that is then
// in force. Returns 0 when getrlimit fails.
uint64_t marrow_lifecycle_descriptors(void) {
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
        return 0;
    if (limit.rlim_cur < limit.rlim_max) {
        struct rlimit raised = {limit.rlim_max, limit.rlim_max};
        if (setrlimit(RLIMIT_NOFILE, &raised) == 0)
            limit.rlim_cur = limit.rlim_max;
    }
    return limit.rlim_cur == RLIM_INFINITY ? UINT64_MAX : (uint64_t)limit.rlim_cur;
}

// Gives each buffer of 1 MiB or more a mapping of its own, which goes back to the system when it is
// freed. glibc starts so, but raises this size to that of each large buffer it frees, up to 32 MiB.
// Later large buffers then leave holes in the heap, and the process keeps their memory.
void marrow_lifecycle_heap(void) {
    (void)mallopt(M_MMAP_THRESHOLD, 1 << 20);
    (void)mallopt(M_TRIM_THRESHOLD, 4 << 20);
}
