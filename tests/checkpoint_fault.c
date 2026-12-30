// Test only, never link this into a release. LD_PRELOAD shim for tests/checkpoint_fault.py.
//
// The binary writes its database through the RocksDB C API. This reports each batch that
// holds a restart checkpoint record (pkg/store/resume.blood) and each commit of the chain
// head to CKPT_REPORT, and arms one fault of the syscall shim of tests/relay_restart.py
// inside one chosen checkpoint batch, so that the syscall shim tears or syncs that batch.
//
// CKPT_TARGET is "WRITE CHUNK STAGE": the WRITEth checkpoint write of the process, the
// chunk index or "head" (the last chunk, with the header), and before (kill before the
// batch), torn or torn1 (half of the first or second write call of its WAL record),
// unsynced (written, then kill before the sync), synced (kill after the sync) or term
// (SIGTERM at the sync, which then completes). With
// CKPT_AFTER=N, writes count from 1 once N multi-chunk checkpoints are published.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct rocksdb_t rocksdb_t;
typedef struct rocksdb_writeoptions_t rocksdb_writeoptions_t;
typedef struct rocksdb_writebatch_t rocksdb_writebatch_t;

#define HEADER_TAG "marrow.checkpoint.1"

struct batch {
    const rocksdb_writebatch_t *id;
    int cleared, slot, header;  // slot numbers, -1 when the batch has no such record
    unsigned long long chunk, length, height, total;
    int has_head;
    unsigned long long head_height, head_immutable;
};

// A batch is made, filled and written by one thread.
static __thread struct batch open_batches[8];
static unsigned long writes, batches, published;  // published: of more than one chunk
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

static struct batch *find(const rocksdb_writebatch_t *id) {
    for (int i = 0; i < 8; i++)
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
    struct batch *b = find(NULL);
    if (!b) abort();
    *b = (struct batch){.id = id, .cleared = -1, .slot = -1, .header = -1};
    return id;
}

void rocksdb_writebatch_destroy(rocksdb_writebatch_t *id) {
    static void (*real)(rocksdb_writebatch_t *);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_destroy");
    struct batch *b = find(id);
    if (b) b->id = NULL;
    real(id);
}

void rocksdb_writebatch_put(rocksdb_writebatch_t *id, const char *key, size_t klen,
                            const char *value, size_t vlen) {
    static void (*real)(rocksdb_writebatch_t *, const char *, size_t, const char *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_put");
    struct batch *b = find(id);
    if (b && klen == 6 && key[0] == 'k') {
        b->slot = key[1];
        b->chunk = big_endian(key + 2, 4);
        b->length = vlen;
    } else if (b && klen == 2 && key[0] == 'k') {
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
    real(id, key, klen, value, vlen);
}

void rocksdb_writebatch_delete_range(rocksdb_writebatch_t *id, const char *start, size_t slen,
                                     const char *end, size_t elen) {
    static void (*real)(rocksdb_writebatch_t *, const char *, size_t, const char *, size_t);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_writebatch_delete_range");
    struct batch *b = find(id);
    if (b && slen == 2 && start[0] == 'k') b->cleared = start[1];
    real(id, start, slen, end, elen);
}

// Make the syscall shim act on the next matching call of this thread: the WAL write or sync
// that rocksdb_write does next.
static void arm(const char *stage) {
    const char *control = getenv("FAULT_CONTROL");
    if (!control) abort();
    const char *line = !strcmp(stage, "torn")       ? "write .log torn 0\n"
                       : !strcmp(stage, "torn1")    ? "write .log torn 1\n"
                       : !strcmp(stage, "unsynced") ? "sync .log before 0\n"
                       : !strcmp(stage, "synced")   ? "sync .log after 0\n"
                       : !strcmp(stage, "term")     ? "sync .log term 0\n"
                                                    : NULL;
    if (!line) abort();
    int fd = open(control, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, line, strlen(line)) != (ssize_t)strlen(line)) abort();
    close(fd);
}

static int targeted(const struct batch *b, char stage[16]) {
    static int fired;
    const char *target = getenv("CKPT_TARGET");
    unsigned long write_number;
    char chunk[16];
    if (fired || !target) return 0;
    if (sscanf(target, "%lu %15s %15s", &write_number, chunk, stage) != 3) abort();
    if (writes != write_number) return 0;
    if (!strcmp(chunk, "head")) {
        if (b->header < 0) return 0;
    } else if (b->slot < 0 || b->chunk != strtoull(chunk, NULL, 10)) {
        return 0;
    }
    return fired = 1;
}

void rocksdb_write(rocksdb_t *db, const rocksdb_writeoptions_t *options,
                   rocksdb_writebatch_t *id, char **error) {
    static void (*real)(rocksdb_t *, const rocksdb_writeoptions_t *, rocksdb_writebatch_t *, char **);
    if (!real) real = dlsym(RTLD_NEXT, "rocksdb_write");
    struct batch *b = find(id);
    int checkpoint = b && (b->cleared >= 0 || b->slot >= 0 || b->header >= 0);
    char line[256];
    unsigned long n = 0;
    if (checkpoint) {
        n = ++batches;
        const char *after = getenv("CKPT_AFTER");
        if (b->cleared >= 0 && b->slot >= 0 && !b->chunk && published >= (after ? strtoul(after, NULL, 10) : 0))
            writes++;
        snprintf(line, sizeof line,
                 "%d batch %lu write=%lu clear=%d slot=%d chunk=%lld length=%llu header=%d "
                 "height=%llu total=%llu\n",
                 getpid(), n, writes, b->cleared, b->slot, b->slot < 0 ? -1 : (long long)b->chunk,
                 b->length, b->header, b->height, b->total);
        say(line);
        char stage[16];
        if (targeted(b, stage)) {
            snprintf(line, sizeof line, "%d fire %lu %s\n", getpid(), n, stage);
            say(line);
            if (!strcmp(stage, "before")) die();
            arm(stage);
        }
    }
    real(db, options, id, error);
    if (*error) return;
    if (checkpoint) {
        snprintf(line, sizeof line, "%d done %lu\n", getpid(), n);
        say(line);
        if (b->header >= 0 && b->slot >= 0 && b->chunk) published++;
    }
    if (b && b->has_head) {
        snprintf(line, sizeof line, "%d head %llu %llu\n", getpid(), b->head_height, b->head_immutable);
        say(line);
    }
}
