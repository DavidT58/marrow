// The descriptor limit of the process: Blood has no getrlimit(2) of its own.
#define _XOPEN_SOURCE 700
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
