// SPDX-License-Identifier: Apache-2.0
// The C helper of tests/power_loss.py.
//
// Preloaded into a node, it records every file operation below PL_DIR, with its data, in the
// order of the calls, into the trace file PL_TRACE. It also records what the node sends on a
// socket and writes to its standard streams, and each write batch of RocksDB. With
// PL_DEFER_MARK set, it moves the removal of the clean mark after the next write batch (a
// mutant of the store's order).
//
// Loaded with ctypes, pl_dump reads a RocksDB database without changing it.
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

enum {
    T_START = 1, T_EXIST, T_OPEN, T_WRITE, T_TRUNCATE, T_ALLOC, T_SYNC, T_DIRSYNC, T_RENAME, T_LINK,
    T_UNLINK, T_MKDIR, T_RMDIR, T_SOCKET, T_STDIO, T_BATCH, T_BATCHED, T_OTHER
};

struct head {
    uint32_t magic;
    uint16_t type, caller;  // caller: 1 the node, 2 RocksDB, 0 other
    uint32_t pid, pathlen, datalen, flags;
    uint64_t a, b;
};
#define MAGIC 0x31524c50u

static char root[PATH_MAX], parent[PATH_MAX];
static size_t root_len;
static int trace = -1;
static int defer_mark;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

#define REAL(name) static __typeof__(name) *real_##name; \
    if (!real_##name) real_##name = (__typeof__(name) *)dlsym(RTLD_NEXT, #name)

static void put(int type, int caller, uint64_t a, uint64_t b, uint32_t flags, const char *path,
                const void *data, size_t len) {
    if (trace < 0) return;
    struct head h = {MAGIC, type, caller, (uint32_t)getpid(), path ? (uint32_t)strlen(path) : 0,
                     (uint32_t)len, flags, a, b};
    struct iovec iov[3] = {{&h, sizeof h}, {(void *)path, h.pathlen}, {(void *)data, len}};
    size_t want = sizeof h + h.pathlen + len;
    static ssize_t (*real_writev_)(int, const struct iovec *, int);
    if (!real_writev_) real_writev_ = dlsym(RTLD_NEXT, "writev");
    ssize_t n = real_writev_(trace, iov, 3);
    if (n != (ssize_t)want) {
        static const char text[] = "power_loss: the trace cannot be written\n";
        ssize_t r = syscall(1, 2, text, sizeof text - 1);
        (void)r;
        abort();
    }
}

// "a//b/./c/" becomes "a/b/c".
static void tidy(char *path) {
    char *out = path;
    for (const char *in = path; *in;) {
        if (in[0] == '/' && in[1] == '/') { in++; continue; }
        if (in[0] == '/' && in[1] == '.' && (in[2] == '/' || !in[2])) { in += 2; continue; }
        *out++ = *in++;
    }
    if (out > path + 1 && out[-1] == '/') out--;
    *out = 0;
}

// The part of the absolute path below root ("" for root itself), or NULL.
static const char *below(const char *path) {
    if (!root_len || strncmp(path, root, root_len)) return NULL;
    if (!path[root_len]) return "";
    return path[root_len] == '/' ? path + root_len + 1 : NULL;
}

// "base/name", when it fits.
static int join(char *out, const char *base, const char *name) {
    size_t a = strlen(base), b = strlen(name);
    if (a + b + 2 > PATH_MAX) return 0;
    memcpy(out, base, a);
    out[a] = '/';
    memcpy(out + a + 1, name, b + 1);
    return 1;
}

// The absolute form of `path` given relative to dirfd.
static int resolve(int dirfd, const char *path, char *out) {
    if (!path) return 0;
    if (path[0] == '/') {
        if (strlen(path) >= PATH_MAX) return 0;
        strcpy(out, path);
    } else {
        char base[PATH_MAX];
        if (dirfd == AT_FDCWD) {
            if (!getcwd(base, sizeof base)) return 0;
        } else {
            char link[64];
            snprintf(link, sizeof link, "/proc/self/fd/%d", dirfd);
            ssize_t n = readlink(link, base, sizeof base - 1);
            if (n < 0) return 0;
            base[n] = 0;
        }
        if (!join(out, base, path)) return 0;
    }
    tidy(out);
    return 1;
}

// The relative path of the open file `fd`, if it lies below root.
static const char *named(int fd, char *buffer) {
    if (trace < 0 || fd < 0 || fd == trace) return NULL;
    char link[64];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, buffer, PATH_MAX - 1);
    if (n < 0) return NULL;
    buffer[n] = 0;
    char *gone = strstr(buffer, " (deleted)");
    if (gone && !gone[10]) *gone = 0;
    return below(buffer);
}

// The info logs of RocksDB never matter for recovery.
static int logs(const char *relative) {
    const char *name = strrchr(relative, '/');
    name = name ? name + 1 : relative;
    return !strncmp(name, "LOG", 3);
}

static uint64_t inode_of(int fd) {
    struct stat s;
    return fstat(fd, &s) ? 0 : s.st_ino;
}

static uint64_t inode_at(const char *path) {
    struct stat s;
    return lstat(path, &s) ? 0 : s.st_ino;
}

static int caller_of(const void *address) {
    Dl_info info;
    if (!dladdr(address, &info) || !info.dli_fname) return 0;
    if (strstr(info.dli_fname, "librocksdb")) return 2;
    return strstr(info.dli_fname, ".so") ? 0 : 1;
}

static void walk(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) return;
    for (struct dirent *e; (e = readdir(dir));) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        char child[PATH_MAX];
        if (!join(child, path, e->d_name)) abort();
        const char *relative = below(child);
        struct stat s;
        if (!relative || logs(relative) || lstat(child, &s)) continue;
        put(T_EXIST, 0, s.st_ino, (uint64_t)s.st_size, S_ISDIR(s.st_mode) ? 1 : 0, relative, NULL, 0);
        if (S_ISDIR(s.st_mode)) walk(child);
    }
    closedir(dir);
}

__attribute__((constructor)) static void setup(void) {
    const char *dir = getenv("PL_DIR"), *out = getenv("PL_TRACE");
    if (!dir || !out || trace >= 0) return;
    if (strlen(dir) >= sizeof root) abort();
    strcpy(root, dir);
    tidy(root);
    root_len = strlen(root);
    strcpy(parent, root);
    char *slash = strrchr(parent, '/');
    if (slash) slash[slash == parent] = 0;
    REAL(open);
    trace = real_open(out, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (trace < 0) abort();
    // Keep the trace away from the descriptors that the node will use.
    int high = fcntl(trace, F_DUPFD_CLOEXEC, 900);
    if (high >= 0) { close(trace); trace = high; }
    defer_mark = getenv("PL_DEFER_MARK") != NULL;
    put(T_START, 0, 0, 0, 0, root, NULL, 0);
    struct stat s;
    if (!stat(root, &s)) {
        put(T_EXIST, 0, s.st_ino, 0, 1, "", NULL, 0);
        walk(root);
    }
}

// Opening, creating and truncating.
static int opened(int fd, const char *absolute, int flags, uint64_t before, int caller) {
    const char *relative = below(absolute);
    if (fd >= 0 && relative && !logs(relative)) {
        uint64_t ino = inode_of(fd);
        uint32_t what = (before == 0 ? 1u : 0u) | (before && (flags & O_TRUNC) ? 2u : 0u);
        put(T_OPEN, caller, ino, (uint64_t)flags, what, relative, NULL, 0);
    }
    return fd;
}

static int open_common(int dirfd, const char *path, int flags, mode_t mode, const void *who) {
    REAL(openat);
    char absolute[PATH_MAX];
    if (trace < 0 || !resolve(dirfd, path, absolute) || !below(absolute))
        return real_openat(dirfd, path, flags, mode);
    pthread_mutex_lock(&lock);
    uint64_t before = inode_at(absolute);
    int fd = real_openat(dirfd, path, flags, mode);
    int saved = errno;
    opened(fd, absolute, flags, before, caller_of(who));
    pthread_mutex_unlock(&lock);
    errno = saved;
    return fd;
}

#define MODE_ARG \
    mode_t mode = 0; \
    if (flags & (O_CREAT | O_TMPFILE)) { \
        va_list ap; va_start(ap, flags); mode = va_arg(ap, mode_t); va_end(ap); \
    }
int open(const char *path, int flags, ...) { MODE_ARG return open_common(AT_FDCWD, path, flags, mode, __builtin_return_address(0)); }
int open64(const char *path, int flags, ...) { MODE_ARG return open_common(AT_FDCWD, path, flags | O_LARGEFILE, mode, __builtin_return_address(0)); }
int openat(int dirfd, const char *path, int flags, ...) { MODE_ARG return open_common(dirfd, path, flags, mode, __builtin_return_address(0)); }
int openat64(int dirfd, const char *path, int flags, ...) { MODE_ARG return open_common(dirfd, path, flags | O_LARGEFILE, mode, __builtin_return_address(0)); }
int __open_2(const char *path, int flags) { return open_common(AT_FDCWD, path, flags, 0, __builtin_return_address(0)); }
int __open64_2(const char *path, int flags) { return open_common(AT_FDCWD, path, flags | O_LARGEFILE, 0, __builtin_return_address(0)); }
int __openat_2(int dirfd, const char *path, int flags) { return open_common(dirfd, path, flags, 0, __builtin_return_address(0)); }
int __openat64_2(int dirfd, const char *path, int flags) { return open_common(dirfd, path, flags | O_LARGEFILE, 0, __builtin_return_address(0)); }
int creat(const char *path, mode_t mode) { return open_common(AT_FDCWD, path, O_CREAT | O_WRONLY | O_TRUNC, mode, __builtin_return_address(0)); }
int creat64(const char *path, mode_t mode) { return open_common(AT_FDCWD, path, O_CREAT | O_WRONLY | O_TRUNC | O_LARGEFILE, mode, __builtin_return_address(0)); }

// Writes: at the offset that the call uses; only the bytes that went in.
static void wrote(int fd, const char *relative, uint64_t offset, const struct iovec *iov, int count,
                  ssize_t done, int caller) {
    if (done <= 0) return;
    size_t left = (size_t)done;
    for (int i = 0; i < count && left; i++) {
        size_t len = iov[i].iov_len < left ? iov[i].iov_len : left;
        if (len) put(T_WRITE, caller, inode_of(fd), offset, 0, relative, iov[i].iov_base, len);
        offset += len;
        left -= len;
    }
}

static uint64_t cursor(int fd) {
    if (fcntl(fd, F_GETFL) & O_APPEND) {
        struct stat s;
        return fstat(fd, &s) ? 0 : (uint64_t)s.st_size;
    }
    off_t at = lseek(fd, 0, SEEK_CUR);
    return at < 0 ? 0 : (uint64_t)at;
}

static int is_socket(int fd) {
    struct stat s;
    return !fstat(fd, &s) && S_ISSOCK(s.st_mode);
}

// What the node tells the outside: the bytes that a socket or a standard stream took.
static void sent(int fd, const struct iovec *iov, int count, ssize_t done) {
    if (done <= 0) return;
    int type = fd <= 2 ? T_STDIO : T_SOCKET;
    if (type == T_SOCKET && !is_socket(fd)) return;
    uint64_t key = type == T_STDIO ? (uint64_t)fd : inode_of(fd);
    size_t left = (size_t)done;
    int saved = errno;
    pthread_mutex_lock(&lock);
    for (int i = 0; i < count && left; i++) {
        size_t len = iov[i].iov_len < left ? iov[i].iov_len : left;
        if (len) put(type, 0, key, 0, 0, NULL, iov[i].iov_base, len);
        left -= len;
    }
    pthread_mutex_unlock(&lock);
    errno = saved;
}

ssize_t write(int fd, const void *data, size_t len) {
    REAL(write);
    if (trace < 0 || fd == trace) return real_write(fd, data, len);
    char buffer[PATH_MAX];
    const char *relative = fd > 2 ? named(fd, buffer) : NULL;
    struct iovec iov = {(void *)data, len};
    if (!relative) {
        ssize_t done = real_write(fd, data, len);
        sent(fd, &iov, 1, done);
        return done;
    }
    pthread_mutex_lock(&lock);
    uint64_t at = cursor(fd);
    ssize_t done = real_write(fd, data, len);
    int saved = errno;
    if (!logs(relative)) wrote(fd, relative, at, &iov, 1, done, caller_of(__builtin_return_address(0)));
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}

ssize_t writev(int fd, const struct iovec *iov, int count) {
    REAL(writev);
    if (trace < 0 || fd == trace) return real_writev(fd, iov, count);
    char buffer[PATH_MAX];
    const char *relative = fd > 2 ? named(fd, buffer) : NULL;
    if (!relative) {
        ssize_t done = real_writev(fd, iov, count);
        sent(fd, iov, count, done);
        return done;
    }
    pthread_mutex_lock(&lock);
    uint64_t at = cursor(fd);
    ssize_t done = real_writev(fd, iov, count);
    int saved = errno;
    if (!logs(relative)) wrote(fd, relative, at, iov, count, done, caller_of(__builtin_return_address(0)));
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}

static ssize_t pwrite_common(int fd, const void *data, size_t len, off_t offset, const void *who) {
    REAL(pwrite);
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (!relative) return real_pwrite(fd, data, len, offset);
    pthread_mutex_lock(&lock);
    // Linux appends a pwrite to a file opened with O_APPEND.
    uint64_t at = fcntl(fd, F_GETFL) & O_APPEND ? cursor(fd) : (uint64_t)offset;
    ssize_t done = real_pwrite(fd, data, len, offset);
    int saved = errno;
    struct iovec iov = {(void *)data, len};
    if (!logs(relative)) wrote(fd, relative, at, &iov, 1, done, caller_of(who));
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
ssize_t pwrite(int fd, const void *data, size_t len, off_t offset) { return pwrite_common(fd, data, len, offset, __builtin_return_address(0)); }
ssize_t pwrite64(int fd, const void *data, size_t len, off64_t offset) { return pwrite_common(fd, data, len, offset, __builtin_return_address(0)); }

static ssize_t pwritev_common(int fd, const struct iovec *iov, int count, off_t offset, const void *who) {
    REAL(pwritev);
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (!relative) return real_pwritev(fd, iov, count, offset);
    pthread_mutex_lock(&lock);
    ssize_t done = real_pwritev(fd, iov, count, offset);
    int saved = errno;
    if (!logs(relative)) wrote(fd, relative, (uint64_t)offset, iov, count, done, caller_of(who));
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
ssize_t pwritev(int fd, const struct iovec *iov, int count, off_t offset) { return pwritev_common(fd, iov, count, offset, __builtin_return_address(0)); }
ssize_t pwritev64(int fd, const struct iovec *iov, int count, off64_t offset) { return pwritev_common(fd, iov, count, offset, __builtin_return_address(0)); }

ssize_t send(int fd, const void *data, size_t len, int flags) {
    REAL(send);
    ssize_t done = real_send(fd, data, len, flags);
    if (trace >= 0 && !(flags & MSG_OOB)) {
        struct iovec iov = {(void *)data, len};
        sent(fd, &iov, 1, done);
    }
    return done;
}

ssize_t sendto(int fd, const void *data, size_t len, int flags, const struct sockaddr *to, socklen_t tolen) {
    REAL(sendto);
    ssize_t done = real_sendto(fd, data, len, flags, to, tolen);
    if (trace >= 0 && !to) {
        struct iovec iov = {(void *)data, len};
        sent(fd, &iov, 1, done);
    }
    return done;
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags) {
    REAL(sendmsg);
    ssize_t done = real_sendmsg(fd, message, flags);
    if (trace >= 0) sent(fd, message->msg_iov, (int)message->msg_iovlen, done);
    return done;
}

// Sizes.
static int truncate_fd(int fd, off_t length, const void *who) {
    REAL(ftruncate);
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (!relative || logs(relative)) return real_ftruncate(fd, length);
    pthread_mutex_lock(&lock);
    int done = real_ftruncate(fd, length);
    int saved = errno;
    if (!done) put(T_TRUNCATE, caller_of(who), inode_of(fd), (uint64_t)length, 0, relative, NULL, 0);
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int ftruncate(int fd, off_t length) { return truncate_fd(fd, length, __builtin_return_address(0)); }
int ftruncate64(int fd, off64_t length) { return truncate_fd(fd, length, __builtin_return_address(0)); }

static int truncate_path(const char *path, off_t length, const void *who) {
    REAL(truncate);
    char absolute[PATH_MAX];
    const char *relative = trace >= 0 && resolve(AT_FDCWD, path, absolute) ? below(absolute) : NULL;
    if (!relative || logs(relative)) return real_truncate(path, length);
    pthread_mutex_lock(&lock);
    int done = real_truncate(path, length);
    int saved = errno;
    if (!done) put(T_TRUNCATE, caller_of(who), inode_at(absolute), (uint64_t)length, 0, relative, NULL, 0);
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int truncate(const char *path, off_t length) { return truncate_path(path, length, __builtin_return_address(0)); }
int truncate64(const char *path, off64_t length) { return truncate_path(path, length, __builtin_return_address(0)); }

static void allocated(int fd, const char *relative, int mode, off_t offset, off_t len, const void *who) {
    uint64_t length = (uint64_t)len;
    put(T_ALLOC, caller_of(who), inode_of(fd), (uint64_t)offset, (uint32_t)mode, relative, &length, sizeof length);
}

static int allocate_common(int fd, int mode, off_t offset, off_t len, const void *who) {
    REAL(fallocate);
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (!relative || logs(relative)) return real_fallocate(fd, mode, offset, len);
    pthread_mutex_lock(&lock);
    int done = real_fallocate(fd, mode, offset, len);
    int saved = errno;
    if (!done) allocated(fd, relative, mode, offset, len, who);
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int fallocate(int fd, int mode, off_t offset, off_t len) { return allocate_common(fd, mode, offset, len, __builtin_return_address(0)); }
int fallocate64(int fd, int mode, off64_t offset, off64_t len) { return allocate_common(fd, mode, offset, len, __builtin_return_address(0)); }

static int posix_allocate_common(int fd, off_t offset, off_t len, const void *who) {
    REAL(posix_fallocate);
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (!relative || logs(relative)) return real_posix_fallocate(fd, offset, len);
    pthread_mutex_lock(&lock);
    int done = real_posix_fallocate(fd, offset, len);
    if (!done) allocated(fd, relative, 0, offset, len, who);
    pthread_mutex_unlock(&lock);
    return done;
}
int posix_fallocate(int fd, off_t offset, off_t len) { return posix_allocate_common(fd, offset, len, __builtin_return_address(0)); }
int posix_fallocate64(int fd, off64_t offset, off64_t len) { return posix_allocate_common(fd, offset, len, __builtin_return_address(0)); }

// Syncs. A directory sync is its own kind; one of the parent of the database folder, "..",
// makes the folder's own name durable.
static int sync_common(int fd, int data, const void *who) {
    REAL(fsync);
    REAL(fdatasync);
    char buffer[PATH_MAX] = "";
    const char *relative = named(fd, buffer);
    if (!relative && trace >= 0 && !strcmp(buffer, parent)) relative = "..";
    if (!relative) return data ? real_fdatasync(fd) : real_fsync(fd);
    pthread_mutex_lock(&lock);
    int done = data ? real_fdatasync(fd) : real_fsync(fd);
    int saved = errno;
    if (!done) {
        struct stat s;
        if (!fstat(fd, &s) && S_ISDIR(s.st_mode))
            put(T_DIRSYNC, caller_of(who), s.st_ino, 0, data, relative, NULL, 0);
        else if (!logs(relative))
            put(T_SYNC, caller_of(who), s.st_ino, 0, data, relative, NULL, 0);
    }
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int fsync(int fd) { return sync_common(fd, 0, __builtin_return_address(0)); }
int fdatasync(int fd) { return sync_common(fd, 1, __builtin_return_address(0)); }

static void unsupported(const char *what, const char *path) {
    pthread_mutex_lock(&lock);
    put(T_OTHER, 0, 0, 0, 0, what, path, path ? strlen(path) : 0);
    pthread_mutex_unlock(&lock);
}

void sync(void) {
    REAL(sync);
    if (trace >= 0) unsupported("sync", NULL);
    real_sync();
}

int syncfs(int fd) {
    REAL(syncfs);
    char buffer[PATH_MAX];
    if (named(fd, buffer)) unsupported("syncfs", buffer);
    return real_syncfs(fd);
}

int msync(void *address, size_t len, int flags) {
    REAL(msync);
    if (trace >= 0) unsupported("msync", NULL);
    return real_msync(address, len, flags);
}

static void mapped(int fd, int protection, int flags) {
    if (fd < 0 || !(protection & PROT_WRITE) || !(flags & MAP_SHARED)) return;
    char buffer[PATH_MAX];
    const char *relative = named(fd, buffer);
    if (relative) unsupported("writable shared mapping", relative);
}

void *mmap(void *address, size_t len, int protection, int flags, int fd, off_t offset) {
    REAL(mmap);
    if (trace >= 0) mapped(fd, protection, flags);
    return real_mmap(address, len, protection, flags, fd, offset);
}

void *mmap64(void *address, size_t len, int protection, int flags, int fd, off64_t offset) {
    REAL(mmap64);
    if (trace >= 0) mapped(fd, protection, flags);
    return real_mmap64(address, len, protection, flags, fd, offset);
}

ssize_t copy_file_range(int in, off64_t *in_offset, int out, off64_t *out_offset, size_t len, unsigned flags) {
    REAL(copy_file_range);
    char buffer[PATH_MAX];
    if (named(out, buffer)) unsupported("copy_file_range", buffer);
    return real_copy_file_range(in, in_offset, out, out_offset, len, flags);
}

// Names.
static int rename_common(int from_dir, const char *from, int to_dir, const char *to, unsigned flags, int caller) {
    REAL(renameat2);
    char a[PATH_MAX], b[PATH_MAX];
    if (trace < 0 || !resolve(from_dir, from, a) || !resolve(to_dir, to, b) || (!below(a) && !below(b)))
        return real_renameat2(from_dir, from, to_dir, to, flags);
    pthread_mutex_lock(&lock);
    int done = real_renameat2(from_dir, from, to_dir, to, flags);
    int saved = errno;
    if (!done) {
        const char *x = below(a), *y = below(b);
        if (!x || !y || flags) put(T_OTHER, 0, 0, 0, 0, "rename out of the database", b, strlen(b));
        else if (!logs(y)) put(T_RENAME, caller, inode_at(b), 0, 0, x, y, strlen(y));
    }
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int rename(const char *from, const char *to) { return rename_common(AT_FDCWD, from, AT_FDCWD, to, 0, caller_of(__builtin_return_address(0))); }
int renameat(int a, const char *from, int b, const char *to) { return rename_common(a, from, b, to, 0, caller_of(__builtin_return_address(0))); }
int renameat2(int a, const char *from, int b, const char *to, unsigned flags) { return rename_common(a, from, b, to, flags, caller_of(__builtin_return_address(0))); }

static int link_common(int from_dir, const char *from, int to_dir, const char *to, int flags) {
    REAL(linkat);
    char a[PATH_MAX], b[PATH_MAX];
    if (trace < 0 || !resolve(from_dir, from, a) || !resolve(to_dir, to, b) || (!below(a) && !below(b)))
        return real_linkat(from_dir, from, to_dir, to, flags);
    pthread_mutex_lock(&lock);
    int done = real_linkat(from_dir, from, to_dir, to, flags);
    int saved = errno;
    if (!done) {
        const char *x = below(a), *y = below(b);
        if (!x || !y) put(T_OTHER, 0, 0, 0, 0, "link out of the database", b, strlen(b));
        else put(T_LINK, 0, inode_at(b), 0, 0, x, y, strlen(y));
    }
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int link(const char *from, const char *to) { return link_common(AT_FDCWD, from, AT_FDCWD, to, 0); }
int linkat(int a, const char *from, int b, const char *to, int flags) { return link_common(a, from, b, to, flags); }

int symlink(const char *to, const char *path) {
    REAL(symlink);
    char a[PATH_MAX];
    if (trace >= 0 && resolve(AT_FDCWD, path, a) && below(a)) unsupported("symlink", a);
    return real_symlink(to, path);
}

static int unlink_common(int dirfd, const char *path, int flags, int caller) {
    REAL(unlinkat);
    char absolute[PATH_MAX];
    const char *relative = trace >= 0 && resolve(dirfd, path, absolute) ? below(absolute) : NULL;
    if (!relative || logs(relative)) return real_unlinkat(dirfd, path, flags);
    pthread_mutex_lock(&lock);
    uint64_t ino = inode_at(absolute);
    int done = real_unlinkat(dirfd, path, flags);
    int saved = errno;
    if (!done) put(flags & AT_REMOVEDIR ? T_RMDIR : T_UNLINK, caller, ino, 0, 0, relative, NULL, 0);
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int unlink(const char *path) { return unlink_common(AT_FDCWD, path, 0, caller_of(__builtin_return_address(0))); }
int unlinkat(int dirfd, const char *path, int flags) { return unlink_common(dirfd, path, flags, caller_of(__builtin_return_address(0))); }
int rmdir(const char *path) { return unlink_common(AT_FDCWD, path, AT_REMOVEDIR, caller_of(__builtin_return_address(0))); }
int remove(const char *path) {
    struct stat s;
    int flags = !lstat(path, &s) && S_ISDIR(s.st_mode) ? AT_REMOVEDIR : 0;
    return unlink_common(AT_FDCWD, path, flags, caller_of(__builtin_return_address(0)));
}

static int mkdir_common(int dirfd, const char *path, mode_t mode) {
    REAL(mkdirat);
    char absolute[PATH_MAX];
    const char *relative = trace >= 0 && resolve(dirfd, path, absolute) ? below(absolute) : NULL;
    if (!relative) return real_mkdirat(dirfd, path, mode);
    pthread_mutex_lock(&lock);
    int done = real_mkdirat(dirfd, path, mode);
    int saved = errno;
    if (!done) put(T_MKDIR, 0, inode_at(absolute), 0, 0, relative, NULL, 0);
    pthread_mutex_unlock(&lock);
    errno = saved;
    return done;
}
int mkdir(const char *path, mode_t mode) { return mkdir_common(AT_FDCWD, path, mode); }
int mkdirat(int dirfd, const char *path, mode_t mode) { return mkdir_common(dirfd, path, mode); }

// Write batches of RocksDB, from the node.
typedef struct rocksdb_t rocksdb_t;
typedef struct rocksdb_writeoptions_t rocksdb_writeoptions_t;
typedef struct rocksdb_writebatch_t rocksdb_writebatch_t;

static struct {
    char *rep;
    size_t size;
    const rocksdb_writeoptions_t *options;
    rocksdb_t *db;
} deferred;

static void batch_write(rocksdb_t *db, const rocksdb_writeoptions_t *options, rocksdb_writebatch_t *batch,
                        char **error) {
    static void (*real)(rocksdb_t *, const rocksdb_writeoptions_t *, rocksdb_writebatch_t *, char **);
    static const char *(*data)(rocksdb_writebatch_t *, size_t *);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_write");
    if (!data) data = dlsym(RTLD_NEXT, "rocksdb_writebatch_data");
    size_t size = 0;
    const char *rep = data(batch, &size);
    pthread_mutex_lock(&lock);
    put(T_BATCH, 0, (uint64_t)(uintptr_t)db, 0, 0, NULL, rep, size);
    pthread_mutex_unlock(&lock);
    real(db, options, batch, error);
    pthread_mutex_lock(&lock);
    put(T_BATCHED, 0, (uint64_t)(uintptr_t)db, 0, *error ? 0 : 1, NULL, NULL, 0);
    pthread_mutex_unlock(&lock);
}

static void flush_deferred(void) {
    if (!deferred.rep) return;
    rocksdb_writebatch_t *(*from)(const char *, size_t) = dlsym(RTLD_NEXT, "rocksdb_writebatch_create_from");
    void (*destroy)(rocksdb_writebatch_t *) = dlsym(RTLD_NEXT, "rocksdb_writebatch_destroy");
    char *error = NULL;
    rocksdb_writebatch_t *batch = from(deferred.rep, deferred.size);
    batch_write(deferred.db, deferred.options, batch, &error);
    destroy(batch);
    free(deferred.rep);
    deferred.rep = NULL;
}

// The removal of the clean mark is a batch of one delete of the key "mclean".
static int removes_mark(const char *rep, size_t size) {
    static const unsigned char want[] = {1, 0, 0, 0, 0x00, 6, 'm', 'c', 'l', 'e', 'a', 'n'};
    return size == 8 + sizeof want && !memcmp(rep + 8, want, sizeof want);
}

void rocksdb_write(rocksdb_t *db, const rocksdb_writeoptions_t *options, rocksdb_writebatch_t *batch,
                   char **error) {
    if (trace < 0) {
        static void (*real)(rocksdb_t *, const rocksdb_writeoptions_t *, rocksdb_writebatch_t *, char **);
        if (!real) real = dlsym(RTLD_NEXT, "rocksdb_write");
        real(db, options, batch, error);
        return;
    }
    if (defer_mark) {
        const char *(*data)(rocksdb_writebatch_t *, size_t *) = dlsym(RTLD_NEXT, "rocksdb_writebatch_data");
        size_t size = 0;
        const char *rep = data(batch, &size);
        if (!deferred.rep && removes_mark(rep, size)) {
            deferred.rep = malloc(size);
            memcpy(deferred.rep, rep, size);
            deferred.size = size;
            deferred.options = options;
            deferred.db = db;
            return;
        }
        batch_write(db, options, batch, error);
        flush_deferred();
        return;
    }
    batch_write(db, options, batch, error);
}

void rocksdb_close(rocksdb_t *db) {
    static void (*real)(rocksdb_t *);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_close");
    if (deferred.rep && deferred.db == db) flush_deferred();
    real(db);
}

// --- Read-only dump of a database, for ctypes. ---

typedef struct rocksdb_options_t rocksdb_options_t;
typedef struct rocksdb_readoptions_t rocksdb_readoptions_t;
typedef struct rocksdb_iterator_t rocksdb_iterator_t;

static struct {
    rocksdb_options_t *(*options_create)(void);
    void (*options_destroy)(rocksdb_options_t *);
    void (*set_paranoid)(rocksdb_options_t *, unsigned char);
    void (*set_recovery)(rocksdb_options_t *, int);
    rocksdb_t *(*open_ro)(const rocksdb_options_t *, const char *, unsigned char, char **);
    void (*close)(rocksdb_t *);
    rocksdb_readoptions_t *(*read_create)(void);
    void (*read_destroy)(rocksdb_readoptions_t *);
    void (*set_checksums)(rocksdb_readoptions_t *, unsigned char);
    rocksdb_iterator_t *(*iter_create)(rocksdb_t *, const rocksdb_readoptions_t *);
    void (*iter_first)(rocksdb_iterator_t *);
    unsigned char (*iter_valid)(const rocksdb_iterator_t *);
    void (*iter_next)(rocksdb_iterator_t *);
    const char *(*iter_key)(const rocksdb_iterator_t *, size_t *);
    const char *(*iter_value)(const rocksdb_iterator_t *, size_t *);
    void (*iter_error)(const rocksdb_iterator_t *, char **);
    void (*iter_destroy)(rocksdb_iterator_t *);
    void (*free_)(void *);
} db_api;

int pl_load(const char *library) {
    void *lib = dlopen(library, RTLD_NOW | RTLD_LOCAL);
    if (!lib) return -1;
#define GET(field, name) if (!(db_api.field = (__typeof__(db_api.field))dlsym(lib, name))) return -1
    GET(options_create, "rocksdb_options_create");
    GET(options_destroy, "rocksdb_options_destroy");
    GET(set_paranoid, "rocksdb_options_set_paranoid_checks");
    GET(set_recovery, "rocksdb_options_set_wal_recovery_mode");
    GET(open_ro, "rocksdb_open_for_read_only");
    GET(close, "rocksdb_close");
    GET(read_create, "rocksdb_readoptions_create");
    GET(read_destroy, "rocksdb_readoptions_destroy");
    GET(set_checksums, "rocksdb_readoptions_set_verify_checksums");
    GET(iter_create, "rocksdb_create_iterator");
    GET(iter_first, "rocksdb_iter_seek_to_first");
    GET(iter_valid, "rocksdb_iter_valid");
    GET(iter_next, "rocksdb_iter_next");
    GET(iter_key, "rocksdb_iter_key");
    GET(iter_value, "rocksdb_iter_value");
    GET(iter_error, "rocksdb_iter_get_error");
    GET(iter_destroy, "rocksdb_iter_destroy");
    GET(free_, "rocksdb_free");
#undef GET
    return 0;
}

struct buffer {
    unsigned char *data;
    size_t len, cap;
};

static void append(struct buffer *b, const void *data, size_t len) {
    if (b->len + len > b->cap) {
        while (b->len + len > b->cap) b->cap = b->cap ? b->cap * 2 : 1 << 16;
        b->data = realloc(b->data, b->cap);
        if (!b->data) abort();
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
}

static void failed(struct buffer *b, char *error) {
    b->len = 0;
    append(b, "\1", 1);
    append(b, error, strlen(error));
    db_api.free_(error);
}

// Sets *out to a status byte (0: then records u32 key length, u32 value length, key, value;
// 1: then the message of RocksDB) and returns its length. Free it with pl_free.
size_t pl_dump(const char *path, unsigned char **out) {
    struct buffer b = {0};
    rocksdb_options_t *options = db_api.options_create();
    db_api.set_paranoid(options, 1);
    db_api.set_recovery(options, 2); // point in time, as the store opens
    char *error = NULL;
    rocksdb_t *db = db_api.open_ro(options, path, 0, &error);
    db_api.options_destroy(options);
    if (error) {
        failed(&b, error);
        *out = b.data;
        return b.len;
    }
    rocksdb_readoptions_t *read = db_api.read_create();
    db_api.set_checksums(read, 1);
    rocksdb_iterator_t *iter = db_api.iter_create(db, read);
    append(&b, "\0", 1);
    for (db_api.iter_first(iter); db_api.iter_valid(iter); db_api.iter_next(iter)) {
        size_t klen, vlen;
        const char *key = db_api.iter_key(iter, &klen);
        const char *value = db_api.iter_value(iter, &vlen);
        uint32_t lengths[2] = {(uint32_t)klen, (uint32_t)vlen};
        append(&b, lengths, sizeof lengths);
        append(&b, key, klen);
        append(&b, value, vlen);
    }
    db_api.iter_error(iter, &error);
    if (error) failed(&b, error);
    db_api.iter_destroy(iter);
    db_api.read_destroy(read);
    db_api.close(db);
    *out = b.data;
    return b.len;
}

void pl_free(unsigned char *data) { free(data); }
