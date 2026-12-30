// Test only, never link this into a release. LD_PRELOAD shim for tests/forge_journal.py.
//
// It records in FJ_TRACE each step with which the guard of pkg/forgeguard replaces its file
// `journal` (create, write, sync, rename, dirsync), and each answer on stdout (ack). The steps
// are known by file name and descriptor, not by the path of the directory. FJ_STOP "EVENT NTH
// WHEN" stops the process with SIGSTOP before or after the NTH such step, or, with WHEN torn,
// after half of the bytes of the NTH write.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int (*real_openat)(int, const char *, int, ...);
static ssize_t (*real_write)(int, const void *, size_t);
static int (*real_fsync)(int);
static int (*real_renameat)(int, const char *, int, const char *);

static int trace = -1;
static char stop_event[16], stop_when[8];
static unsigned stop_nth;

enum { CREATE, WRITE, SYNC, RENAME, DIRSYNC, ACK, EVENTS };
static const char *const names[EVENTS] = {"create", "write", "sync", "rename", "dirsync", "ack"};
static unsigned seen[EVENTS];
// A rename that its directory has not flushed yet, and that directory.
static int renamed;
static struct stat renamed_in;

__attribute__((constructor)) static void setup(void) {
    if (real_openat) return;
    real_openat = dlsym(RTLD_NEXT, "openat");
    real_write = dlsym(RTLD_NEXT, "write");
    real_fsync = dlsym(RTLD_NEXT, "fsync");
    real_renameat = dlsym(RTLD_NEXT, "renameat");
    const char *path = getenv("FJ_TRACE");
    if (!path) abort();
    trace = real_openat(AT_FDCWD, path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (trace < 0) abort();
    const char *cut = getenv("FJ_STOP");
    if (cut && sscanf(cut, "%15s %u %7s", stop_event, &stop_nth, stop_when) != 3) abort();
}

__attribute__((format(printf, 1, 2))) static void note(const char *format, ...) {
    char line[1024];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(line, sizeof line, format, args);
    va_end(args);
    if (n < 0 || n >= (int)sizeof line || real_write(trace, line, n) != n) abort();
}

static void stop(int event, const char *when) {
    if (strcmp(names[event], stop_event) || seen[event] != stop_nth || strcmp(when, stop_when)) return;
    note("stop %s %u %s\n", stop_event, stop_nth, stop_when);
    raise(SIGSTOP);
}

static void begin(int event) {
    seen[event]++;
    stop(event, "before");
}

static const char *leaf(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

// A file that is to become the journal.
static int staged(const char *path) {
    const char *name = leaf(path);
    return strstr(name, "journal") && strcmp(name, "journal");
}

static int located(int fd, char *path, size_t size) {
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, size - 1);
    if (n < 0) return 0;
    path[n] = 0;
    return 1;
}

static int opened(int dirfd, const char *path, int flags, mode_t mode) {
    setup();
    int create = (flags & O_CREAT) && staged(path);
    if (create) begin(CREATE);
    int fd = real_openat(dirfd, path, flags, mode);
    if (create && fd >= 0) {
        note("create %s\n", leaf(path));
        stop(CREATE, "after");
    }
    return fd;
}

int open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return opened(AT_FDCWD, path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    return opened(dirfd, path, flags, mode);
}

ssize_t write(int fd, const void *data, size_t len) {
    setup();
    char path[4096];
    if (fd == 1) {
        begin(ACK);
        ssize_t n = real_write(fd, data, len);
        if (n >= 0) {
            note("ack %.*s\n", (int)strcspn(data, "\n"), (const char *)data);
            stop(ACK, "after");
        }
        return n;
    }
    if (fd <= 2 || !located(fd, path, sizeof path) || !staged(path)) return real_write(fd, data, len);
    begin(WRITE);
    size_t half = 0;
    if (!strcmp(stop_event, "write") && seen[WRITE] == stop_nth && !strcmp(stop_when, "torn")) {
        half = len / 2;
        if (real_write(fd, data, half) != (ssize_t)half) abort();
        stop(WRITE, "torn");
    }
    ssize_t n = real_write(fd, (const char *)data + half, len - half);
    if (n < 0) return n;
    note("write %zd\n", (ssize_t)half + n);
    stop(WRITE, "after");
    return (ssize_t)half + n;
}

int fsync(int fd) {
    setup();
    char path[4096];
    struct stat status;
    int event = -1;
    if (located(fd, path, sizeof path) && staged(path)) event = SYNC;
    else if (renamed && !fstat(fd, &status) && status.st_dev == renamed_in.st_dev && status.st_ino == renamed_in.st_ino)
        event = DIRSYNC;
    if (event < 0) return real_fsync(fd);
    begin(event);
    int result = real_fsync(fd);
    if (!result) {
        if (event == DIRSYNC) renamed = 0;
        note("%s\n", names[event]);
        stop(event, "after");
    }
    return result;
}

int renameat(int olddirfd, const char *old, int newdirfd, const char *new) {
    setup();
    int ours = !strcmp(leaf(new), "journal");
    if (ours) begin(RENAME);
    int result = real_renameat(olddirfd, old, newdirfd, new);
    if (ours && !result) {
        const char *slash = strrchr(new, '/');
        char parent[4096] = ".";
        if (slash) snprintf(parent, sizeof parent, "%.*s", (int)(slash - new), new);
        if (fstatat(newdirfd, parent, &renamed_in, 0)) abort();
        renamed = 1;
        note("rename\n");
        stop(RENAME, "after");
    }
    return result;
}
