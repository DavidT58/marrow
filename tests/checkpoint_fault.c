// Test only, never link this into a release. LD_PRELOAD shim for tests/checkpoint_fault.py.
//
// The binary writes its database through the RocksDB C API and the bytes of a restart checkpoint
// into the file of its slot with pwrite (pkg/store/resume.blood). This reports to CKPT_REPORT each
// batch that removes or publishes a checkpoint header, each chunk of a checkpoint file and each
// commit of the chain head, and arms one fault in one step of one checkpoint write. In a batch, the
// syscall shim of tests/relay_restart.py then tears or syncs it.
//
// CKPT_TARGET is "WRITE STEP STAGE": the WRITEth checkpoint write of the process; the step "clear"
// (the batch that removes the slot's old header), a chunk index, "head" (the batch with the new
// header) or "start" (the first step: "clear", or else chunk 0); and the stage before (kill before
// the step), torn (half of the chunk, or of the first write call of the batch's WAL record),
// unsynced (written, then kill before a sync), synced (a batch: kill after its sync) or term
// (SIGTERM at the step, which then completes). With CKPT_AFTER=N, writes count from 1 once N
// multi-chunk checkpoints are published.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

typedef struct rocksdb_t rocksdb_t;
typedef struct rocksdb_writeoptions_t rocksdb_writeoptions_t;
typedef struct rocksdb_writebatch_t rocksdb_writebatch_t;

#define HEADER_TAG "marrow.checkpoint.1"
#define CHUNK_BYTES 2097152ull

struct batch {
    const rocksdb_writebatch_t *id;
    int cleared, header;  // slot numbers, -1 when the batch has no such record
    unsigned long long height, total;
    int has_head;
    unsigned long long head_height, head_immutable;
};

// The commit worker writes batches that the loop made, so the state is shared.
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
// Held while a batch is written and reported. A chunk fault takes it before the kill, so that a
// commit in flight on the worker is complete in the database and in the report.
static pthread_mutex_t writing = PTHREAD_MUTEX_INITIALIZER;
static struct batch open_batches[16];
static unsigned long writes, steps, published;  // published: of more than one chunk
static int cleared_first = -1;  // the slot of a write whose chunk 0 follows its "clear" step
static int report = -1;

static void say(const char *line) {
    if (report < 0) {
        const char *path = getenv("CKPT_REPORT");
        if (!path) return;
        report = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
        if (report < 0) abort();
    }
    size_t n = strlen(line);
    if (write(report, line, n) != (ssize_t)n) abort();
}

static void die(void) {
    kill(getpid(), SIGKILL);
    for (;;) pause();
}

// Counts a write that starts, once CKPT_AFTER checkpoints are published.
static int starts(void) {
    const char *after = getenv("CKPT_AFTER");
    if (published < (after ? strtoul(after, NULL, 10) : 0)) return 0;
    writes++;
    return 1;
}

static int targeted(const char *step, int first, char stage[16]) {
    static int fired;
    const char *target = getenv("CKPT_TARGET");
    unsigned long write_number;
    char wanted[16];
    if (fired || !target) return 0;
    if (sscanf(target, "%lu %15s %15s", &write_number, wanted, stage) != 3) abort();
    if (writes != write_number || (strcmp(wanted, step) && !(first && !strcmp(wanted, "start")))) return 0;
    return fired = 1;
}

// Reports a step and returns its number.
static unsigned long begin(int clear, int slot, long long chunk, int header, unsigned long long height,
                           unsigned long long total) {
    unsigned long n = ++steps;
    char line[256];
    snprintf(line, sizeof line,
             "%d batch %lu write=%lu clear=%d slot=%d chunk=%lld header=%d height=%llu total=%llu chunks=%llu\n",
             getpid(), n, writes, clear, slot, chunk, header, height, total, (total + CHUNK_BYTES - 1) / CHUNK_BYTES);
    say(line);
    return n;
}

static void fire(unsigned long n, const char *stage) {
    char line[64];
    snprintf(line, sizeof line, "%d fire %lu %s\n", getpid(), n, stage);
    say(line);
}

static void done(unsigned long n) {
    char line[64];
    snprintf(line, sizeof line, "%d done %lu\n", getpid(), n);
    say(line);
}

static struct batch *find(const rocksdb_writebatch_t *id) {
    for (int i = 0; i < 16; i++)
        if (open_batches[i].id == id) return &open_batches[i];
    return NULL;
}

static unsigned long long big_endian(const char *bytes, int n) {
    unsigned long long value = 0;
    for (int i = 0; i < n; i++) value = value << 8 | (unsigned char)bytes[i];
    return value;
}

rocksdb_writebatch_t *rocksdb_writebatch_create(void) {
    static rocksdb_writebatch_t *(*real)(void);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_create");
    rocksdb_writebatch_t *id = real();
    pthread_mutex_lock(&lock);
    struct batch *b = find(NULL);
    if (!b) abort();
    *b = (struct batch){.id = id, .cleared = -1, .header = -1};
    pthread_mutex_unlock(&lock);
    return id;
}

void rocksdb_writebatch_destroy(rocksdb_writebatch_t *id) {
    static void (*real)(rocksdb_writebatch_t *);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_destroy");
    pthread_mutex_lock(&lock);
    struct batch *b = find(id);
    if (b) b->id = NULL;
    pthread_mutex_unlock(&lock);
    real(id);
}

void rocksdb_writebatch_put(rocksdb_writebatch_t *id, const char *key, size_t klen,
                            const char *value, size_t vlen) {
    static void (*real)(rocksdb_writebatch_t *, const char *, size_t, const char *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_put");
    pthread_mutex_lock(&lock);
    struct batch *b = find(id);
    if (b && klen == 2 && key[0] == 'k') {
        // tag, u64 sequence, u64 height, u64 slot, [32] hash, u64 number, u64 total, identity
        size_t tag = strlen(HEADER_TAG);
        if (vlen < tag + 72 || memcmp(value, HEADER_TAG, tag)) abort();
        b->header = key[1];
        b->height = big_endian(value + tag + 8, 8);
        b->total = big_endian(value + tag + 64, 8);
    } else if (b && klen == 5 && !memcmp(key, "mhead", 5) && vlen == 16) {
        b->has_head = 1;
        b->head_height = big_endian(value, 8);
        b->head_immutable = big_endian(value + 8, 8);
    }
    pthread_mutex_unlock(&lock);
    real(id, key, klen, value, vlen);
}

void rocksdb_writebatch_delete(rocksdb_writebatch_t *id, const char *key, size_t klen) {
    static void (*real)(rocksdb_writebatch_t *, const char *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_delete");
    pthread_mutex_lock(&lock);
    struct batch *b = find(id);
    if (b && klen == 2 && key[0] == 'k') b->cleared = key[1];
    pthread_mutex_unlock(&lock);
    real(id, key, klen);
}

// Make the syscall shim act on the next matching call of this thread: the WAL write or sync
// that rocksdb_write does next.
static void arm(const char *stage) {
    const char *control = getenv("FAULT_CONTROL");
    if (!control) abort();
    const char *line = !strcmp(stage, "torn")       ? "write .log torn 0\n"
                       : !strcmp(stage, "unsynced") ? "sync .log before 0\n"
                       : !strcmp(stage, "synced")   ? "sync .log after 0\n"
                       : !strcmp(stage, "term")     ? "sync .log term 0\n"
                                                    : NULL;
    if (!line) abort();
    int fd = open(control, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, line, strlen(line)) != (ssize_t)strlen(line)) abort();
    close(fd);
}

void rocksdb_write(rocksdb_t *db, const rocksdb_writeoptions_t *options,
                   rocksdb_writebatch_t *id, char **error) {
    static void (*real)(rocksdb_t *, const rocksdb_writeoptions_t *, rocksdb_writebatch_t *, char **);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_write");
    pthread_mutex_lock(&lock);
    struct batch *found = find(id), b = found ? *found : (struct batch){.cleared = -1, .header = -1};
    int checkpoint = b.cleared >= 0 || b.header >= 0;
    unsigned long n = 0;
    char stage[16];
    int armed = 0;
    if (checkpoint) {
        // A switch of branch removes headers in its commit: that starts no write.
        int clears = b.cleared >= 0 && !b.has_head;
        int first = 0;
        if (clears) {
            cleared_first = b.cleared;
            first = starts();
        }
        n = begin(b.cleared, b.header >= 0 ? b.header : b.cleared, -1, b.header, b.height, b.total);
        if ((clears && targeted("clear", first, stage)) || (b.header >= 0 && targeted("head", 0, stage))) {
            fire(n, stage);
            if (!strcmp(stage, "before")) die();
            armed = 1;
        }
    }
    pthread_mutex_unlock(&lock);
    pthread_mutex_lock(&writing);
    if (armed) arm(stage);
    real(db, options, id, error);
    if (*error) {
        pthread_mutex_unlock(&writing);
        return;
    }
    pthread_mutex_lock(&lock);
    if (checkpoint) {
        done(n);
        if (b.header >= 0 && b.total > CHUNK_BYTES) published++;
    }
    if (b.has_head) {
        char line[96];
        snprintf(line, sizeof line, "%d head %llu %llu\n", getpid(), b.head_height, b.head_immutable);
        say(line);
    }
    pthread_mutex_unlock(&lock);
    pthread_mutex_unlock(&writing);
}

// The slot of the checkpoint file that `fd` is, or -1.
static int checkpoint_slot(int fd) {
    char link[64], path[4096];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, path, sizeof path - 1);
    if (n < 0) return -1;
    path[n] = 0;
    const char *name = strrchr(path, '/');
    int slot;
    char end;
    if (!name || sscanf(name, "/checkpoint-%d.da%c", &slot, &end) != 2 || end != 't') return -1;
    return slot;
}

typedef ssize_t pwrite_t(int, const void *, size_t, off_t);

static ssize_t chunk_write(pwrite_t *real, int fd, const void *data, size_t len, off_t offset) {
    int slot = checkpoint_slot(fd);
    if (slot < 0) return real(fd, data, len, offset);
    pthread_mutex_lock(&lock);
    unsigned long long chunk = (unsigned long long)offset / CHUNK_BYTES;
    int first = 0;
    if (offset == 0) {
        if (cleared_first == slot) cleared_first = -1;
        else first = starts();
    }
    unsigned long n = begin(-1, slot, (long long)chunk, -1, 0, len);
    char wanted[24], stage[16];
    snprintf(wanted, sizeof wanted, "%llu", chunk);
    int armed = targeted(wanted, first, stage);
    if (armed) fire(n, stage);
    pthread_mutex_unlock(&lock);
    if (armed) {
        if (strcmp(stage, "term")) pthread_mutex_lock(&writing);
        if (!strcmp(stage, "before")) die();
        if (!strcmp(stage, "torn") && real(fd, data, len / 2, offset) < 0) abort();
        if (!strcmp(stage, "unsynced") && real(fd, data, len, offset) < 0) abort();
        if (!strcmp(stage, "torn") || !strcmp(stage, "unsynced")) die();
        if (strcmp(stage, "term")) abort();
        kill(getpid(), SIGTERM);
    }
    ssize_t written = real(fd, data, len, offset);
    if (written >= 0) {
        pthread_mutex_lock(&lock);
        done(n);
        pthread_mutex_unlock(&lock);
    }
    return written;
}

ssize_t pwrite(int fd, const void *data, size_t len, off_t offset) {
    static pwrite_t *real;
    if (!real) real = (pwrite_t *)dlsym(RTLD_NEXT, "pwrite");
    return chunk_write(real, fd, data, len, offset);
}

ssize_t pwrite64(int fd, const void *data, size_t len, off64_t offset) {
    static pwrite_t *real;
    if (!real) real = (pwrite_t *)dlsym(RTLD_NEXT, "pwrite64");
    return chunk_write(real, fd, data, len, offset);
}
