// Test only: arrivals.py preloads this into its `marrow run` and into nothing else. While
// the file $MARROW_HOLD_SYNC exists, a durable sync of a RocksDB write-ahead log (*.log)
// waits, for at most 20 s, then goes to libc. The first sync that waits writes
// "$MARROW_HOLD_SYNC.held": process, thread and file.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static void hold(int fd) {
    const char *gate = getenv("MARROW_HOLD_SYNC");
    if (!gate || access(gate, F_OK) != 0) return;
    char link[64], path[PATH_MAX], mark[PATH_MAX];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n < 4 || memcmp(path + n - 4, ".log", 4) != 0) return;
    path[n] = 0;
    snprintf(mark, sizeof mark, "%s.held", gate);
    int out = open(mark, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out >= 0) {
        dprintf(out, "%d %ld %s\n", getpid(), (long)syscall(SYS_gettid), path);
        close(out);
    }
    const struct timespec step = {0, 5000000};
    for (int i = 0; i < 4000 && access(gate, F_OK) == 0; i++) nanosleep(&step, NULL);
    if (out >= 0) unlink(mark);  // Let the test arm the next sync only after this one resumes.
}

int fdatasync(int fd) {
    static int (*real)(int);
    if (!real) real = (int (*)(int))dlsym(RTLD_NEXT, "fdatasync");
    hold(fd);
    return real(fd);
}

int fsync(int fd) {
    static int (*real)(int);
    if (!real) real = (int (*)(int))dlsym(RTLD_NEXT, "fsync");
    hold(fd);
    return real(fd);
}
