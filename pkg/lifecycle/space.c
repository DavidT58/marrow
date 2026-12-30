// The sizes of `resources`: Blood has no statvfs(3) of its own.
#define _XOPEN_SOURCE 700
#include <stdint.h>
#include <sys/statvfs.h>

// The bytes that an unprivileged user can still write to the file system of `path`, and its size.
// Returns -1 when statvfs fails or reports no blocks: a size of zero is not a size.
int32_t marrow_lifecycle_space(const char *path, uint64_t *available, uint64_t *capacity) {
    struct statvfs fs;
    if (statvfs(path, &fs) != 0 || fs.f_blocks == 0 ||
        __builtin_mul_overflow(fs.f_bavail, fs.f_frsize, available) ||
        __builtin_mul_overflow(fs.f_blocks, fs.f_frsize, capacity))
        return -1;
    return 0;
}
