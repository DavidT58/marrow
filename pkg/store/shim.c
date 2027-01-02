// SPDX-License-Identifier: Apache-2.0
// Copies RocksDB-owned memory into caller-owned buffers with explicit lengths, opens a database
// to write, and makes the system calls of the files beside the RocksDB files.
// Every RocksDB pointer is released here or by the caller; no caller buffer is retained.
// Storage policy lives in Blood.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <nmmintrin.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

// The RocksDB 8.9 C API functions used here. Blood compiles C sources without CPATH,
// so these repeat <rocksdb/c.h> instead of including it.
typedef struct rocksdb_pinnableslice_t rocksdb_pinnableslice_t;
typedef struct rocksdb_iterator_t rocksdb_iterator_t;
typedef struct rocksdb_readoptions_t rocksdb_readoptions_t;
void rocksdb_readoptions_set_iterate_upper_bound(rocksdb_readoptions_t *options, const char *key, size_t len);
void rocksdb_free(void *ptr);
const char *rocksdb_pinnableslice_value(const rocksdb_pinnableslice_t *slice, size_t *len);
const char *rocksdb_iter_key(const rocksdb_iterator_t *iter, size_t *len);
const char *rocksdb_iter_value(const rocksdb_iterator_t *iter, size_t *len);
unsigned char rocksdb_iter_valid(const rocksdb_iterator_t *iter);
void rocksdb_iter_seek(rocksdb_iterator_t *iter, const char *key, size_t len);
void rocksdb_iter_next(rocksdb_iterator_t *iter);
void rocksdb_iter_get_error(const rocksdb_iterator_t *iter, char **error);
void rocksdb_iter_destroy(rocksdb_iterator_t *iter);
typedef struct rocksdb_t rocksdb_t;
typedef struct rocksdb_options_t rocksdb_options_t;
rocksdb_options_t *rocksdb_options_create(void);
void rocksdb_options_destroy(rocksdb_options_t *options);
void rocksdb_get_options_from_string(const rocksdb_options_t *base, const char *text, rocksdb_options_t *options,
                                     char **error);
rocksdb_t *rocksdb_open(const rocksdb_options_t *options, const char *path, char **error);
void rocksdb_close(rocksdb_t *db);
typedef struct rocksdb_writeoptions_t rocksdb_writeoptions_t;
typedef struct rocksdb_writebatch_t rocksdb_writebatch_t;
rocksdb_iterator_t *rocksdb_create_iterator(rocksdb_t *db, const rocksdb_readoptions_t *options);
rocksdb_writeoptions_t *rocksdb_writeoptions_create(void);
void rocksdb_writeoptions_set_sync(rocksdb_writeoptions_t *options, unsigned char value);
void rocksdb_writeoptions_destroy(rocksdb_writeoptions_t *options);
void rocksdb_write(rocksdb_t *db, const rocksdb_writeoptions_t *options, rocksdb_writebatch_t *batch, char **error);
void rocksdb_writebatch_put(rocksdb_writebatch_t *batch, const char *key, size_t klen, const char *value, size_t vlen);
void rocksdb_writebatch_delete(rocksdb_writebatch_t *batch, const char *key, size_t klen);
void rocksdb_writebatch_destroy(rocksdb_writebatch_t *batch);
rocksdb_readoptions_t *rocksdb_readoptions_create(void);
void rocksdb_readoptions_set_verify_checksums(rocksdb_readoptions_t *options, unsigned char value);
void rocksdb_readoptions_destroy(rocksdb_readoptions_t *options);
rocksdb_pinnableslice_t *rocksdb_get_pinned(rocksdb_t *db, const rocksdb_readoptions_t *options, const char *key,
                                            size_t klen, char **error);
void rocksdb_pinnableslice_destroy(rocksdb_pinnableslice_t *slice);

// A process-unique number for each open store, so that a snapshot of one store is never
// read through another.
uint64_t marrow_store_next_instance(void) {
    static _Atomic uint64_t next = 1;
    return atomic_fetch_add(&next, 1);
}

// State keys start with 's'. An iterator bounded at the next kind byte never walks the records
// after them, such as the tombstones of pruned undo records. RocksDB keeps the pointer, so the
// bound is static.
void marrow_store_bound_state(rocksdb_readoptions_t *options) {
    static const char end = 't';
    rocksdb_readoptions_set_iterate_upper_bound(options, &end, 1);
}

// Copies at most cap bytes of an error message, frees it and returns the bytes copied.
uint64_t marrow_store_error_take(char *message, uint8_t *out, size_t cap) {
    size_t len = strlen(message);
    if (len > cap) len = cap;
    if (len != 0) memcpy(out, message, len);
    rocksdb_free(message);
    return len;
}

// Makes each log of the database and its folder durable. Returns 0 or an errno.
static int sync_logs(const char *path) {
    DIR *dir = opendir(path);
    if (dir == NULL) return errno;
    int failed = 0;
    struct dirent *entry;
    while (failed == 0 && (entry = readdir(dir)) != NULL) {
        size_t len = strlen(entry->d_name);
        if (len < 4 || strcmp(entry->d_name + len - 4, ".log") != 0) continue;
        int fd = openat(dirfd(dir), entry->d_name, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || fdatasync(fd) != 0) failed = errno;
        if (fd >= 0) (void)close(fd);
    }
    if (failed == 0 && fsync(dirfd(dir)) != 0) failed = errno;
    (void)closedir(dir);
    return failed;
}

// Opens a database to write. The recovery keeps what it reads in the log and writes no table:
// RocksDB 8.9 names such a table in its manifest before it syncs the folder. A record that the
// recovery reads can still be only in the page cache, so the logs are synced before the caller
// writes anything.
rocksdb_t *marrow_store_open(const rocksdb_options_t *options, const char *path, char **error) {
    rocksdb_options_t *writer = rocksdb_options_create();
    rocksdb_get_options_from_string(options, "avoid_flush_during_recovery=true", writer, error);
    rocksdb_t *db = *error == NULL ? rocksdb_open(writer, path, error) : NULL;
    rocksdb_options_destroy(writer);
    if (db == NULL) return NULL;
    int failed = sync_logs(path);
    if (failed == 0) return db;
    rocksdb_close(db);
    char reason[128], message[192];
    snprintf(message, sizeof message, "IO error: sync of the log: %s", strerror_r(failed, reason, sizeof reason));
    *error = strdup(message);
    return NULL;
}

uint64_t marrow_store_pinned_len(const rocksdb_pinnableslice_t *slice) {
    size_t len = 0;
    (void)rocksdb_pinnableslice_value(slice, &len);
    return len;
}

// Copies the pinned value; len must be the length marrow_store_pinned_len reported.
void marrow_store_pinned_copy(const rocksdb_pinnableslice_t *slice, uint8_t *out, size_t len) {
    size_t have = 0;
    const char *value = rocksdb_pinnableslice_value(slice, &have);
    if (len > have) len = have;
    if (len != 0) memcpy(out, value, len);
}

// Iterator key and value: return the length; copy only when it fits in cap.
uint64_t marrow_store_iter_key(const rocksdb_iterator_t *iter, uint8_t *out, size_t cap) {
    size_t len = 0;
    const char *key = rocksdb_iter_key(iter, &len);
    if (len != 0 && len <= cap) memcpy(out, key, len);
    return len;
}

uint64_t marrow_store_iter_value(const rocksdb_iterator_t *iter, uint8_t *out, size_t cap) {
    size_t len = 0;
    const char *value = rocksdb_iter_value(iter, &len);
    if (len != 0 && len <= cap) memcpy(out, value, len);
    return len;
}

// The files beside the RocksDB files. A call returns a negated errno when it fails.

int64_t marrow_store_dir_open(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

// Kind 0 holds block bytes, kind 1 undo records, kind 2 the bytes of a checkpoint slot.
static void file_name(char name[32], uint8_t kind, uint32_t number) {
    if (kind == 2)
        snprintf(name, 32, "checkpoint-%u.dat", number);
    else
        snprintf(name, 32, "%s-%06u.seg", kind == 0 ? "blocks" : "undo", number);
}

static int64_t open_segment(int32_t dir, uint8_t kind, uint32_t number, int flags) {
    char name[32];
    file_name(name, kind, number);
    int fd = openat(dir, name, flags | O_CLOEXEC, 0644);
    return fd < 0 ? -errno : fd;
}

// Mode 0 reads, mode 1 writes into an existing file, mode 2 creates an empty one.
int64_t marrow_store_file_open(int32_t dir, uint8_t kind, uint32_t number, uint8_t mode) {
    int flags = mode == 0 ? O_RDONLY : mode == 1 ? O_WRONLY : O_WRONLY | O_CREAT | O_TRUNC;
    return open_segment(dir, kind, number, flags);
}

int64_t marrow_store_file_write(int32_t fd, uint64_t offset, const uint8_t *data, size_t len) {
    while (len != 0) {
        ssize_t n = pwrite(fd, data, len, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 ? -errno : -EIO;
        data += n, len -= (size_t)n, offset += (uint64_t)n;
    }
    return 0;
}

// Fills the buffer or fails; a file that ends first gives -ENODATA.
int64_t marrow_store_file_read(int32_t fd, uint64_t offset, uint8_t *out, size_t len) {
    while (len != 0) {
        ssize_t n = pread(fd, out, len, (off_t)offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return n < 0 ? -errno : -ENODATA;
        out += n, len -= (size_t)n, offset += (uint64_t)n;
    }
    return 0;
}

// The same through a descriptor of its own, so that any thread can read.
int64_t marrow_store_range_read(int32_t dir, uint8_t kind, uint32_t number, uint64_t offset, uint8_t *out, size_t len) {
    int64_t fd = marrow_store_file_open(dir, kind, number, 0);
    if (fd < 0) return fd;
    int64_t failed = marrow_store_file_read((int32_t)fd, offset, out, len);
    (void)close((int)fd);
    return failed;
}

int64_t marrow_store_file_size(int32_t fd) {
    struct stat s;
    return fstat(fd, &s) ? -errno : s.st_size;
}

int64_t marrow_store_file_truncate(int32_t fd, uint64_t size) { return ftruncate(fd, (off_t)size) ? -errno : 0; }

int64_t marrow_store_file_sync(int32_t fd) { return fdatasync(fd) ? -errno : 0; }

// Makes the names of new files durable.
int64_t marrow_store_dir_sync(int32_t dir) { return fsync(dir) ? -errno : 0; }

// 1 when there is no such file.
int64_t marrow_store_file_unlink(int32_t dir, uint8_t kind, uint32_t number) {
    char name[32];
    file_name(name, kind, number);
    if (!unlinkat(dir, name, 0)) return 0;
    return errno == ENOENT ? 1 : -errno;
}

void marrow_store_file_close(int32_t fd) { (void)close(fd); }

// CRC-32C of `data` after bytes whose CRC-32C is `crc`. The build targets x86-64-v3, which has the
// instruction.
__attribute__((target("sse4.2"))) static uint32_t crc32c_extend(uint32_t crc, const uint8_t *data, size_t len) {
    uint64_t state = crc ^ 0xffffffffu;
    for (; len >= 8; data += 8, len -= 8) {
        uint64_t word;
        memcpy(&word, data, 8);
        state = _mm_crc32_u64(state, word);
    }
    for (; len != 0; data++, len--) state = _mm_crc32_u8((uint32_t)state, *data);
    return (uint32_t)state ^ 0xffffffffu;
}

uint32_t marrow_store_crc32c(const uint8_t *data, size_t len) { return crc32c_extend(0, data, len); }

uint64_t marrow_store_errno_text(int32_t code, uint8_t *out, size_t cap) {
    char text[128];
    const char *message = strerror_r(code, text, sizeof text);
    size_t len = strlen(message);
    if (len > cap) len = cap;
    if (len != 0) memcpy(out, message, len);
    return len;
}

// The thread of one store that does the disk work of its commits and checkpoint records, so that the
// loop does not wait for it. One job at a time. A read job gets the old values that a commit needs
// for its undo records. A write job appends to the segment files, syncs them and then writes its
// batch. While a job runs, the loop writes nothing to the database; it may read.

// What the loop hands to a job, and what a read job gives back. A buffer stays for the next job; a
// larger one than BUFFER_KEEP is freed when the next one begins.
#define BUFFER_KEEP ((size_t)32 << 20)
struct buffer {
    uint8_t *data;
    size_t len, cap;
};

// Appends n bytes; 0 without memory.
static int buffer_put(struct buffer *b, const void *data, size_t n) {
    if (n > b->cap - b->len) {
        size_t cap = b->cap != 0 ? b->cap : 4096;
        while (cap - b->len < n) cap *= 2;
        uint8_t *grown = realloc(b->data, cap);
        if (grown == NULL) return 0;
        b->data = grown, b->cap = cap;
    }
    if (n != 0) memcpy(b->data + b->len, data, n);
    b->len += n;
    return 1;
}

static void buffer_reset(struct buffer *b) {
    b->len = 0;
    if (b->cap <= BUFFER_KEEP) return;
    free(b->data);
    b->data = NULL, b->cap = 0;
}

static void buffer_release(struct buffer *b) {
    free(b->data);
    *b = (struct buffer){0};
}

// The rows and the undo record of a staged block (staged.blood), which the loop adds over several
// turns. The commit then puts the rows into its batch and the record where it belongs: the worker
// does it, or without one the loop. So no turn builds a batch or a record of millions of rows.
#define ROW_DELETE UINT32_MAX
#define ROW_RECORD (UINT32_MAX - 1)

// Before the key and the value of a row. `value` is a length, ROW_DELETE or ROW_RECORD.
struct row {
    uint32_t key, value;
};

struct marrow_store_staging {
    struct buffer rows;
    // The undo record of the block, and its CRC-32C.
    struct buffer record;
    uint32_t crc;
    // Counts the stagings, so that a stale one adds nothing.
    uint64_t round;
};

// Past 1 MiB a buffer of a staging grows to this at once. malloc maps a chunk of this size, and a
// mapped chunk grows without a copy, which the loop would pay in one turn.
#define STAGED_MAPPED ((size_t)64 << 20)

static int staged_put(struct buffer *b, const void *data, size_t n) {
    if (n > b->cap - b->len && b->cap < STAGED_MAPPED && b->len + n > (size_t)1 << 20) {
        uint8_t *grown = realloc(b->data, STAGED_MAPPED);
        if (grown == NULL) return 0;
        b->data = grown, b->cap = STAGED_MAPPED;
    }
    return buffer_put(b, data, n);
}

struct marrow_store_staging *marrow_store_staging_new(void) { return calloc(1, sizeof(struct marrow_store_staging)); }

static void staging_release(struct marrow_store_staging *s) {
    buffer_release(&s->rows);
    buffer_release(&s->record);
    s->crc = 0;
}

void marrow_store_staging_free(struct marrow_store_staging *s) {
    staging_release(s);
    free(s);
}

// Drops what the staging before left and returns the number of the new one.
uint64_t marrow_store_staging_begin(struct marrow_store_staging *s) {
    staging_release(s);
    return ++s->round;
}

uint64_t marrow_store_staging_round(const struct marrow_store_staging *s) { return s->round; }

static int staging_row(struct marrow_store_staging *s, const uint8_t *key, size_t klen, uint32_t value_len,
                       const uint8_t *value, size_t vlen) {
    struct row r = {(uint32_t)klen, value_len};
    return staged_put(&s->rows, &r, sizeof r) && staged_put(&s->rows, key, klen) && staged_put(&s->rows, value, vlen);
}

// Adds a put or a delete to the rows. 0 without memory.
uint8_t marrow_store_staging_put(struct marrow_store_staging *s, const uint8_t *key, size_t klen, const uint8_t *value,
                                 size_t vlen) {
    return staging_row(s, key, klen, (uint32_t)vlen, value, vlen);
}

uint8_t marrow_store_staging_delete(struct marrow_store_staging *s, const uint8_t *key, size_t klen) {
    return staging_row(s, key, klen, ROW_DELETE, NULL, 0);
}

// A put of the undo record under `key`, as a derived store keeps it.
uint8_t marrow_store_staging_put_record(struct marrow_store_staging *s, const uint8_t *key, size_t klen) {
    return staging_row(s, key, klen, ROW_RECORD, NULL, 0);
}

// Adds the next entries of the undo record, 0 without memory.
uint8_t marrow_store_staging_record(struct marrow_store_staging *s, const uint8_t *data, size_t len) {
    if (!staged_put(&s->record, data, len)) return 0;
    s->crc = crc32c_extend(s->crc, data, len);
    return 1;
}

uint64_t marrow_store_staging_record_len(const struct marrow_store_staging *s) { return s->record.len; }
uint32_t marrow_store_staging_record_crc(const struct marrow_store_staging *s) { return s->crc; }
uint64_t marrow_store_staging_rows_len(const struct marrow_store_staging *s) { return s->rows.len; }

// Puts the rows into `batch` and frees the buffers.
void marrow_store_staging_apply(struct marrow_store_staging *s, rocksdb_writebatch_t *batch) {
    for (size_t at = 0; at < s->rows.len;) {
        struct row r;
        memcpy(&r, s->rows.data + at, sizeof r);
        at += sizeof r;
        const char *key = (const char *)s->rows.data + at;
        at += r.key;
        if (r.value == ROW_DELETE) {
            rocksdb_writebatch_delete(batch, key, r.key);
        } else if (r.value == ROW_RECORD) {
            rocksdb_writebatch_put(batch, key, r.key, (const char *)s->record.data, s->record.len);
        } else {
            rocksdb_writebatch_put(batch, key, r.key, (const char *)s->rows.data + at, r.value);
            at += r.value;
        }
    }
    staging_release(s);
}

// One append to a segment file, followed in the buffer by its `len` bytes, unless they are the
// staged undo record.
struct append {
    uint64_t offset, len;
    uint32_t segment;
    uint8_t kind, create, staged;
};

// The value of one key that a read job got: `len` bytes of `out` from `at`.
struct value {
    size_t at, len;
    uint8_t found;
};

enum job { IDLE, WRITE, READ };

struct marrow_store_worker {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t turn;
    rocksdb_t *db;
    rocksdb_writeoptions_t *write, *unsynced;
    rocksdb_readoptions_t *read;
    // The appends of a write job, or the keys of a read job; the loop fills it while idle.
    struct buffer in;
    // The values of a read job, in the order of its keys: `values` holds a struct value for each.
    struct buffer out, values;
    uint8_t ordered;
    enum job job;
    // A write job: its batch, the database folder (-1 for a record without appends), synced or not.
    rocksdb_writebatch_t *batch;
    int32_t dir;
    uint8_t sync;
    // The staged block whose rows join the batch and whose undo record an append writes, or NULL.
    struct marrow_store_staging *staged;
    // The file of the last append of each kind, or -1. It stays open, so that a commit needs no free
    // descriptor, unless it begins a segment.
    int fd[2];
    uint32_t segment[2];
    // Owned by the caller of worker_wait. Only the writer touches fd[] while a job runs.
    int reader;
    // One reactor may wait for a completion. Only the worker owns the
    // descriptor. Under lock: arm, signal once, drain on taking the job.
    int notice, armed;
    uint32_t readable;
    int quit;
    // The result of the last job: a negated errno, or the message of RocksDB.
    int64_t failed;
    char *error;
    // When the job came, and how long the last one took from then to its end, in nanoseconds.
    uint64_t given, ns;
};

static uint64_t monotonic_ns(void) {
    struct timespec t;
    (void)clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}

// Staging gives the first write of each key in byte order. Keep the
// cursor on the first key at or above the requested one, even on a miss.
// A sparse gap costs at most six steps before the next seek.
static int walk_to(rocksdb_iterator_t *it, const char *key, size_t len) {
    for (unsigned steps = 0; rocksdb_iter_valid(it); ++steps) {
        size_t n;
        const char *at = rocksdb_iter_key(it, &n);
        int order = memcmp(at, key, n < len ? n : len);
        if (order > 0) return 0;
        if (order == 0 && n >= len) return n == len;
        if (steps < 6) rocksdb_iter_next(it);
        else rocksdb_iter_seek(it, key, len);
    }
    return 0;
}

static int64_t job_read(struct marrow_store_worker *w, char **error) {
    rocksdb_iterator_t *it = NULL;
    int64_t failed = 0;
    for (size_t at = 0; at < w->in.len;) {
        uint32_t len;
        memcpy(&len, w->in.data + at, sizeof len);
        at += sizeof len;
        const char *key = (const char *)w->in.data + at;
        at += len;
        struct value v = {w->out.len, 0, 0};
        const char *data = NULL;
        rocksdb_pinnableslice_t *slice = NULL;
        if (w->ordered) {
            if (it == NULL) {
                it = rocksdb_create_iterator(w->db, w->read);
                if (it == NULL) return -ENOMEM;
                rocksdb_iter_seek(it, key, len);
            }
            v.found = walk_to(it, key, len);
            if (v.found) data = rocksdb_iter_value(it, &v.len);
        } else {
            slice = rocksdb_get_pinned(w->db, w->read, key, len, error);
            if (*error != NULL) return 0;
            v.found = slice != NULL;
            if (v.found) data = rocksdb_pinnableslice_value(slice, &v.len);
        }
        int kept = buffer_put(&w->out, data, v.len);
        if (slice != NULL) rocksdb_pinnableslice_destroy(slice);
        if (!kept || !buffer_put(&w->values, &v, sizeof v)) {
            failed = -ENOMEM;
            break;
        }
    }
    if (it != NULL) {
        rocksdb_iter_get_error(it, error);
        rocksdb_iter_destroy(it);
    }
    return failed;
}

static int64_t sync_file(int fd) { return fdatasync(fd) ? -errno : 0; }

static void close_file(int *fd) {
    if (*fd >= 0) (void)close(*fd);
    *fd = -1;
}

static int64_t job_write(struct marrow_store_worker *w, char **error) {
    // Whether this job appended to the open file of each kind, and whether it made a file.
    int appended[2] = {0, 0}, created = 0;
    int64_t failed = 0;
    for (size_t at = 0; failed == 0 && at < w->in.len;) {
        struct append a;
        memcpy(&a, w->in.data + at, sizeof a);
        at += sizeof a;
        int *fd = &w->fd[a.kind];
        if (a.create || w->segment[a.kind] != a.segment) {
            if (appended[a.kind]) failed = sync_file(*fd);
            close_file(fd);
            appended[a.kind] = 0;
        }
        if (failed == 0 && *fd < 0) {
            int flags = a.kind == 0 ? O_RDWR : O_WRONLY;
            if (a.create) flags |= O_CREAT | O_TRUNC;
            int64_t opened = open_segment(w->dir, a.kind, a.segment, flags);
            if (opened < 0) failed = opened;
            else *fd = (int)opened, w->segment[a.kind] = a.segment;
            created |= a.create;
        }
        const uint8_t *data = a.staged ? w->staged->record.data : w->in.data + at;
        if (failed == 0) failed = marrow_store_file_write(*fd, a.offset, data, a.len);
        appended[a.kind] = 1;
        if (!a.staged) at += a.len;
    }
    for (int i = 0; failed == 0 && i < 2; i++)
        if (appended[i]) failed = sync_file(w->fd[i]);
    if (failed == 0 && created && fsync(w->dir)) failed = -errno;
    if (failed == 0 && w->staged != NULL) marrow_store_staging_apply(w->staged, w->batch);
    // A record must not reach the disk before the bytes that it names.
    if (failed == 0) rocksdb_write(w->db, w->sync ? w->write : w->unsynced, w->batch, error);
    // The job owns its batch: a large one is then freed here, not by the loop.
    rocksdb_writebatch_destroy(w->batch);
    return failed;
}

static void *worker_run(void *arg) {
    struct marrow_store_worker *w = arg;
    (void)pthread_mutex_lock(&w->lock);
    for (;;) {
        while (w->job == IDLE && !w->quit) (void)pthread_cond_wait(&w->turn, &w->lock);
        if (w->job == IDLE) break;
        enum job job = w->job;
        (void)pthread_mutex_unlock(&w->lock);
        char *error = NULL;
        int64_t failed = job == READ ? job_read(w, &error) : job_write(w, &error);
        uint64_t ns = monotonic_ns() - w->given;
        (void)pthread_mutex_lock(&w->lock);
        w->ns = ns;
        w->failed = failed;
        w->error = error;
        w->job = IDLE;
        if (w->armed) {
            int rc;
            do rc = eventfd_write(w->notice, 1); while (rc && errno == EINTR);
            if (rc) {
                if (!failed && !error) w->failed = -errno;
                w->armed = 0;
            }
        }
        (void)pthread_cond_broadcast(&w->turn);
    }
    (void)pthread_mutex_unlock(&w->lock);
    return NULL;
}

static void worker_free(struct marrow_store_worker *w) {
    for (int i = 0; i < 2; i++) close_file(&w->fd[i]);
    close_file(&w->reader);
    close_file(&w->notice);
    rocksdb_writeoptions_destroy(w->write);
    rocksdb_writeoptions_destroy(w->unsynced);
    rocksdb_readoptions_destroy(w->read);
    free(w->in.data);
    free(w->out.data);
    free(w->values.data);
    (void)pthread_cond_destroy(&w->turn);
    (void)pthread_mutex_destroy(&w->lock);
    free(w);
}

// NULL when the thread does not start.
struct marrow_store_worker *marrow_store_worker_start(rocksdb_t *db) {
    struct marrow_store_worker *w = calloc(1, sizeof *w);
    if (w == NULL) return NULL;
    w->db = db;
    w->fd[0] = w->fd[1] = w->reader = w->notice = -1;
    w->write = rocksdb_writeoptions_create();
    rocksdb_writeoptions_set_sync(w->write, 1);
    w->unsynced = rocksdb_writeoptions_create();
    w->read = rocksdb_readoptions_create();
    rocksdb_readoptions_set_verify_checksums(w->read, 1);
    (void)pthread_mutex_init(&w->lock, NULL);
    (void)pthread_cond_init(&w->turn, NULL);
    if (pthread_create(&w->thread, NULL, worker_run, w) != 0) {
        worker_free(w);
        return NULL;
    }
    return w;
}

// Begins the next job, while the worker is idle. The values of the last read job stay.
void marrow_store_worker_begin(struct marrow_store_worker *w) {
    buffer_reset(&w->in);
    w->staged = NULL;
}

// Adds an append of a write job: it copies `len` bytes of `data` to `offset` of a segment file,
// which `create` makes anew. 0 without memory.
uint8_t marrow_store_worker_append(struct marrow_store_worker *w, uint8_t kind, uint32_t segment, uint64_t offset,
                                   uint8_t create, const uint8_t *data, size_t len) {
    struct append a = {offset, len, segment, kind, create, 0};
    return buffer_put(&w->in, &a, sizeof a) && buffer_put(&w->in, data, len);
}

// Gives the next write job the staged block: the rows join its batch.
void marrow_store_worker_staged(struct marrow_store_worker *w, struct marrow_store_staging *staged) { w->staged = staged; }

// As marrow_store_worker_append, of the undo record of the staged block, of `len` bytes.
uint8_t marrow_store_worker_append_staged(struct marrow_store_worker *w, uint8_t kind, uint32_t segment,
                                          uint64_t offset, uint8_t create, uint64_t len) {
    struct append a = {offset, len, segment, kind, create, 1};
    return buffer_put(&w->in, &a, sizeof a);
}

// Adds a key of a read job. 0 without memory.
uint8_t marrow_store_worker_key(struct marrow_store_worker *w, const uint8_t *key, size_t len) {
    uint32_t n = (uint32_t)len;
    return buffer_put(&w->in, &n, sizeof n) && buffer_put(&w->in, key, len);
}

static void give(struct marrow_store_worker *w, enum job job) {
    (void)pthread_mutex_lock(&w->lock);
    w->job = job;
    w->given = monotonic_ns();
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
}

// Gives the idle worker the appends and `batch`, which it writes `sync`ed or not after them, and
// then destroys.
void marrow_store_worker_give(struct marrow_store_worker *w, rocksdb_writebatch_t *batch, int32_t dir, uint8_t sync) {
    w->batch = batch;
    w->dir = dir;
    w->sync = sync;
    give(w, WRITE);
}

// Gives the idle worker the reads of the keys.
void marrow_store_worker_fetch(struct marrow_store_worker *w, uint8_t ordered) {
    w->ordered = ordered;
    buffer_reset(&w->out);
    buffer_reset(&w->values);
    give(w, READ);
}

// Writes the undo record of the staged block at `offset` of the open segment `fd`, without a worker.
int64_t marrow_store_staging_write(const struct marrow_store_staging *s, int32_t fd, uint64_t offset) {
    return marrow_store_file_write(fd, offset, s->record.data, s->record.len);
}

uint8_t marrow_store_worker_busy(struct marrow_store_worker *w) {
    (void)pthread_mutex_lock(&w->lock);
    uint8_t busy = w->job != IDLE;
    (void)pthread_mutex_unlock(&w->lock);
    return busy;
}

// A job that ended between the last poll and this call needs no signal.
// Otherwise a completion before epoll registration leaves the fd readable.
// Return 1 for a completed job, 0 to wait, or a negated errno. Give back
// the fd only on creation. Closing the worker removes its registration.
int64_t marrow_store_worker_arm(struct marrow_store_worker *w, int32_t *opened) {
    (void)pthread_mutex_lock(&w->lock);
    int64_t result = w->job == IDLE;
    if (!result && !w->armed) {
        if (w->notice < 0) {
            w->notice = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            if (w->notice < 0) result = -errno;
            else *opened = w->notice;
        }
        w->armed = w->notice >= 0;
    }
    (void)pthread_mutex_unlock(&w->lock);
    return result;
}

// Waits for the job to end. Returns 0 or a negated errno; *error takes the message of RocksDB, to
// free with marrow_store_error_take.
int64_t marrow_store_worker_wait(struct marrow_store_worker *w, char **error) {
    (void)pthread_mutex_lock(&w->lock);
    while (w->job != IDLE) (void)pthread_cond_wait(&w->turn, &w->lock);
    if (w->armed) {
        eventfd_t count;
        int rc;
        do rc = eventfd_read(w->notice, &count); while (rc && errno == EINTR);
        if (rc && !w->failed && !w->error) w->failed = -errno;
        w->armed = 0;
    }
    // The next job can rotate the writer's descriptor at any time. Duplicate
    // it once per block segment, while idle. Without a spare descriptor a
    // read opens its file by name, as it does for an older segment.
    if (w->fd[0] >= 0 && (w->reader < 0 || w->readable != w->segment[0])) {
        close_file(&w->reader);
        w->reader = fcntl(w->fd[0], F_DUPFD_CLOEXEC, 0);
        w->readable = w->segment[0];
    }
    int64_t failed = w->failed;
    *error = w->error;
    w->failed = 0;
    w->error = NULL;
    (void)pthread_mutex_unlock(&w->lock);
    return failed;
}

// Borrow only for pread, until the next worker_wait or worker_stop. A
// removed block segment must still give the normal missing-file error.
int32_t marrow_store_worker_block_fd(const struct marrow_store_worker *w, uint32_t segment) {
    if (w->reader < 0 || w->readable != segment) return -1;
    struct stat st;
    return fstat(w->reader, &st) == 0 && st.st_nlink != 0 ? w->reader : -1;
}

// After marrow_store_worker_wait: the time of the job that it took, from the give to its end.
uint64_t marrow_store_worker_ns(struct marrow_store_worker *w) { return w->ns; }

// After a read job: the length of the value of key `index`, or -1 when the database has none.
int64_t marrow_store_worker_value(const struct marrow_store_worker *w, uint64_t index) {
    struct value v;
    memcpy(&v, w->values.data + index * sizeof v, sizeof v);
    return v.found ? (int64_t)v.len : -1;
}

// Copies that value; len must be its length.
void marrow_store_worker_copy(const struct marrow_store_worker *w, uint64_t index, uint8_t *out, size_t len) {
    struct value v;
    memcpy(&v, w->values.data + index * sizeof v, sizeof v);
    if (len > v.len) len = v.len;
    if (len != 0) memcpy(out, w->out.data + v.at, len);
}

// Ends the thread of an idle worker.
void marrow_store_worker_stop(struct marrow_store_worker *w) {
    (void)pthread_mutex_lock(&w->lock);
    w->quit = 1;
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
    (void)pthread_join(w->thread, NULL);
    worker_free(w);
}

// The thread of one store that writes the files of its restart checkpoints, so that neither the
// loop nor a commit waits for their writes and syncs. The loop copies the bytes of a write, in
// order, into the buffers; the thread writes them, keeps at most two of them on their way to the
// disk, and syncs the file at the end. One write at a time: an opening drops what waits of the one
// before.
#define WRITER_BUFFERS 2
#define WRITER_BYTES (2u << 20)
// The file gets blocks ahead of its data in steps of this. A journal commit, which a commit of
// blocks waits for, then does not wait for the data of the checkpoint (ext4, data=ordered).
#define PREALLOCATE ((uint64_t)64 << 20)

struct marrow_store_writer {
    pthread_t thread;
    pthread_mutex_t lock;
    // The thread waits on `turn`, marrow_store_writer_wait on `idle`.
    pthread_cond_t turn, idle;
    int32_t dir;
    // The buffers that wait, `count` of them from `first` on.
    struct {
        uint64_t offset;
        size_t len;
        uint8_t *data;
    } buffers[WRITER_BUFFERS];
    unsigned first, count;
    // Each opening takes the next number: a failure counts only for its own write.
    uint64_t write, length;
    uint32_t slot;
    // `writing` while the thread writes the first buffer, `busy` while it has work.
    int opening, finishing, writing, busy, quit;
    int64_t failed;
};

// Writes one buffer into blocks that the file has ahead of its data and starts its writeback.
// Then it waits for the writeback of the one before.
static int64_t writer_piece(int fd, const uint8_t *data, uint64_t offset, size_t len, uint64_t *allocated,
                            uint64_t *before, size_t *before_len) {
    while (offset + len > *allocated) {
        // A file system that cannot writes as well, only with slower commits meanwhile.
        (void)fallocate(fd, FALLOC_FL_KEEP_SIZE, (off_t)*allocated, (off_t)PREALLOCATE);
        *allocated += PREALLOCATE;
    }
    int64_t failed = marrow_store_file_write(fd, offset, data, len);
    if (failed != 0) return failed;
    if (sync_file_range(fd, (off64_t)offset, (off64_t)len, SYNC_FILE_RANGE_WRITE)) return -errno;
    if (*before_len != 0 &&
        sync_file_range(fd, (off64_t)*before, (off64_t)*before_len,
                        SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER))
        return -errno;
    *before = offset;
    *before_len = len;
    return 0;
}

static void *writer_run(void *arg) {
    struct marrow_store_writer *w = arg;
    int fd = -1;
    uint64_t allocated = 0, before = 0;
    size_t before_len = 0;
    (void)pthread_mutex_lock(&w->lock);
    while (!w->quit) {
        if (!w->opening && w->count == 0 && !w->finishing) {
            w->busy = 0;
            (void)pthread_cond_broadcast(&w->idle);
            (void)pthread_cond_wait(&w->turn, &w->lock);
            continue;
        }
        w->busy = 1;
        uint64_t write = w->write;
        int64_t failed = w->failed;
        if (w->opening) {
            w->opening = 0;
            uint32_t slot = w->slot;
            (void)pthread_mutex_unlock(&w->lock);
            if (fd >= 0) (void)close(fd);
            int64_t opened = marrow_store_file_open(w->dir, 2, slot, 2);
            fd = opened < 0 ? -1 : (int)opened;
            failed = opened < 0 ? opened : 0;
            allocated = 0;
            before_len = 0;
            (void)pthread_mutex_lock(&w->lock);
        } else if (w->count != 0) {
            unsigned i = w->first;
            w->writing = 1;
            (void)pthread_mutex_unlock(&w->lock);
            if (failed == 0) {
                failed = writer_piece(fd, w->buffers[i].data, w->buffers[i].offset, w->buffers[i].len, &allocated,
                                      &before, &before_len);
                // A file that failed gives its space back at once: the next commit needs it.
                if (failed != 0) (void)ftruncate(fd, 0);
            }
            (void)pthread_mutex_lock(&w->lock);
            w->writing = 0;
            w->first = (i + 1) % WRITER_BUFFERS;
            w->count--;
        } else {
            w->finishing = 0;
            uint64_t length = w->length;
            (void)pthread_mutex_unlock(&w->lock);
            // The file is cut to its length and made durable with its name; a failed one is emptied.
            if (failed == 0 && (ftruncate(fd, (off_t)length) || fdatasync(fd) || fsync(w->dir))) {
                failed = -errno;
                (void)ftruncate(fd, 0);
            }
            if (fd >= 0) (void)close(fd);
            fd = -1;
            (void)pthread_mutex_lock(&w->lock);
        }
        if (write == w->write) w->failed = failed;
    }
    (void)pthread_mutex_unlock(&w->lock);
    if (fd >= 0) (void)close(fd);
    return NULL;
}

static void writer_free(struct marrow_store_writer *w) {
    for (unsigned i = 0; i < WRITER_BUFFERS; i++) free(w->buffers[i].data);
    (void)pthread_cond_destroy(&w->turn);
    (void)pthread_cond_destroy(&w->idle);
    (void)pthread_mutex_destroy(&w->lock);
    free(w);
}

// NULL when the thread or its buffers do not start. It opens its files in the folder `dir`.
struct marrow_store_writer *marrow_store_writer_start(int32_t dir) {
    struct marrow_store_writer *w = calloc(1, sizeof *w);
    if (w == NULL) return NULL;
    w->dir = dir;
    (void)pthread_mutex_init(&w->lock, NULL);
    (void)pthread_cond_init(&w->turn, NULL);
    (void)pthread_cond_init(&w->idle, NULL);
    int ready = 1;
    for (unsigned i = 0; i < WRITER_BUFFERS; i++) ready &= (w->buffers[i].data = malloc(WRITER_BYTES)) != NULL;
    if (!ready || pthread_create(&w->thread, NULL, writer_run, w) != 0) {
        writer_free(w);
        return NULL;
    }
    return w;
}

// Starts a write of the file of checkpoint slot `slot`, which the thread empties first.
void marrow_store_writer_open(struct marrow_store_writer *w, uint32_t slot) {
    (void)pthread_mutex_lock(&w->lock);
    w->write++;
    w->opening = 1;
    w->finishing = 0;
    w->slot = slot;
    w->failed = 0;
    w->count = (unsigned)w->writing;
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
}

// Copies the next `len` bytes of the write, at `offset` of its file; 0 while all buffers wait.
uint8_t marrow_store_writer_put(struct marrow_store_writer *w, uint64_t offset, const uint8_t *data, size_t len) {
    (void)pthread_mutex_lock(&w->lock);
    uint8_t room = w->count < WRITER_BUFFERS && len <= WRITER_BYTES;
    if (room) {
        unsigned i = (w->first + w->count) % WRITER_BUFFERS;
        memcpy(w->buffers[i].data, data, len);
        w->buffers[i].offset = offset;
        w->buffers[i].len = len;
        w->count++;
        (void)pthread_cond_signal(&w->turn);
    }
    (void)pthread_mutex_unlock(&w->lock);
    return room;
}

// After the last bytes: the file is cut to `length`, synced and closed.
void marrow_store_writer_finish(struct marrow_store_writer *w, uint64_t length) {
    (void)pthread_mutex_lock(&w->lock);
    w->finishing = 1;
    w->length = length;
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
}

// The failure of this write as a negated errno; otherwise 1 while the thread has work of it, 0 after.
int64_t marrow_store_writer_state(struct marrow_store_writer *w) {
    (void)pthread_mutex_lock(&w->lock);
    int64_t state = w->failed != 0 ? w->failed : (w->busy || w->opening || w->count != 0 || w->finishing);
    (void)pthread_mutex_unlock(&w->lock);
    return state;
}

// Waits until the thread has done all of its work: 0, or the failure of this write.
int64_t marrow_store_writer_wait(struct marrow_store_writer *w) {
    (void)pthread_mutex_lock(&w->lock);
    while (w->busy || w->opening || w->count != 0 || w->finishing) (void)pthread_cond_wait(&w->idle, &w->lock);
    int64_t failed = w->failed;
    (void)pthread_mutex_unlock(&w->lock);
    return failed;
}

// Ends the thread after the buffer that it writes; what waits is dropped.
void marrow_store_writer_stop(struct marrow_store_writer *w) {
    (void)pthread_mutex_lock(&w->lock);
    w->quit = 1;
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
    (void)pthread_join(w->thread, NULL);
    writer_free(w);
}

// A thread that reads ahead the pages of a scan of a snapshot: the state records from a key while
// they keep its first byte, in order, as `merged` of pin.blood reads them. It keeps SCAN_PAGES pages
// at most and reads on when one is taken. The iterator holds the records of its snapshot by itself.
#define SCAN_PAGES 32

struct marrow_store_scan {
    pthread_t thread;
    pthread_mutex_t lock;
    // The thread waits on it for a free page.
    pthread_cond_t turn;
    rocksdb_iterator_t *iter;
    // The key of the first record, with the kind byte of the state.
    struct buffer from;
    uint64_t limit;
    // `count` pages wait from `first` on. A page holds each record as a big-endian u64 of the two
    // lengths (the key without the kind byte, then the value) and their bytes. An empty page ends
    // the scan.
    struct buffer pages[SCAN_PAGES];
    unsigned first, count;
    int quit;
    // A failed read or a lack of memory ends the scan.
    int64_t failed;
    char *error;
};

static int64_t scan_page(struct marrow_store_scan *s, struct buffer *page, char **error) {
    const uint8_t *from = s->from.data;
    buffer_reset(page);
    for (uint64_t rows = 0; rows < s->limit && rocksdb_iter_valid(s->iter); rows++) {
        size_t klen, vlen;
        const char *key = rocksdb_iter_key(s->iter, &klen);
        if (klen < 2 || (uint8_t)key[0] != from[0] || (uint8_t)key[1] != from[1]) break;
        const char *value = rocksdb_iter_value(s->iter, &vlen);
        uint64_t lens = __builtin_bswap64((uint64_t)(klen - 1) << 32 | vlen);
        if (!buffer_put(page, &lens, sizeof lens) || !buffer_put(page, key + 1, klen - 1) ||
            !buffer_put(page, value, vlen))
            return -ENOMEM;
        rocksdb_iter_next(s->iter);
    }
    if (page->len == 0) rocksdb_iter_get_error(s->iter, error);
    return 0;
}

static void *scan_run(void *arg) {
    struct marrow_store_scan *s = arg;
    rocksdb_iter_seek(s->iter, (const char *)s->from.data, s->from.len);
    int ended = 0;
    (void)pthread_mutex_lock(&s->lock);
    while (!s->quit && !ended) {
        if (s->count == SCAN_PAGES) {
            (void)pthread_cond_wait(&s->turn, &s->lock);
            continue;
        }
        struct buffer *page = &s->pages[(s->first + s->count) % SCAN_PAGES];
        (void)pthread_mutex_unlock(&s->lock);
        char *error = NULL;
        int64_t failed = scan_page(s, page, &error);
        // Dropping the last iterator can reclaim many obsolete table files.
        // Finish that work here before the reader can see the end of the scan.
        if (page->len == 0 || failed != 0 || error != NULL) {
            rocksdb_iter_destroy(s->iter);
            s->iter = NULL;
        }
        (void)pthread_mutex_lock(&s->lock);
        if (failed != 0 || error != NULL) {
            s->failed = failed;
            s->error = error;
            ended = 1;
        } else {
            ended = page->len == 0;
            s->count++;
        }
    }
    (void)pthread_mutex_unlock(&s->lock);
    return NULL;
}

static void scan_free(struct marrow_store_scan *s) {
    if (s->iter != NULL) rocksdb_iter_destroy(s->iter);
    for (unsigned i = 0; i < SCAN_PAGES; i++) free(s->pages[i].data);
    free(s->from.data);
    if (s->error != NULL) rocksdb_free(s->error);
    (void)pthread_cond_destroy(&s->turn);
    (void)pthread_mutex_destroy(&s->lock);
    free(s);
}

// Starts the scan of `options` from the state key `from`, at least two bytes, in pages of `limit`
// records. NULL when the thread does not start.
struct marrow_store_scan *marrow_store_scan_start(rocksdb_t *db, const rocksdb_readoptions_t *options,
                                                  const uint8_t *from, size_t len, uint64_t limit) {
    struct marrow_store_scan *s = calloc(1, sizeof *s);
    if (s == NULL) return NULL;
    (void)pthread_mutex_init(&s->lock, NULL);
    (void)pthread_cond_init(&s->turn, NULL);
    s->iter = rocksdb_create_iterator(db, options);
    s->limit = limit;
    if (!buffer_put(&s->from, from, len) || pthread_create(&s->thread, NULL, scan_run, s) != 0) {
        scan_free(s);
        return NULL;
    }
    return s;
}

// The length of the next page, -1 while it is not read, or -2 after a failure.
int64_t marrow_store_scan_ready(struct marrow_store_scan *s) {
    (void)pthread_mutex_lock(&s->lock);
    int64_t len = s->count != 0 ? (int64_t)s->pages[s->first].len : s->failed != 0 || s->error != NULL ? -2 : -1;
    (void)pthread_mutex_unlock(&s->lock);
    return len;
}

// After -2 of marrow_store_scan_ready: the negated errno, or 0 with the message of RocksDB in
// *error, to free with marrow_store_error_take.
int64_t marrow_store_scan_failure(struct marrow_store_scan *s, char **error) {
    (void)pthread_mutex_lock(&s->lock);
    int64_t failed = s->failed;
    *error = s->error;
    s->error = NULL;
    (void)pthread_mutex_unlock(&s->lock);
    return failed;
}

// The two lengths of the record at `at` of the next page, whose length marrow_store_scan_ready
// gave: the key length in the high half, the value length in the low one. The thread does not touch
// a page that waits.
uint64_t marrow_store_scan_row(const struct marrow_store_scan *s, size_t at) {
    uint64_t lens;
    memcpy(&lens, s->pages[s->first].data + at, sizeof lens);
    return __builtin_bswap64(lens);
}

// Copies the key and the value of that record, of the lengths that marrow_store_scan_row gave.
void marrow_store_scan_copy(const struct marrow_store_scan *s, size_t at, uint8_t *key, size_t klen, uint8_t *value,
                            size_t vlen) {
    const uint8_t *data = s->pages[s->first].data + at + sizeof(uint64_t);
    if (klen != 0) memcpy(key, data, klen);
    if (vlen != 0) memcpy(value, data + klen, vlen);
}

// Frees the next page and lets the thread read on.
void marrow_store_scan_release(struct marrow_store_scan *s) {
    (void)pthread_mutex_lock(&s->lock);
    s->first = (s->first + 1) % SCAN_PAGES;
    s->count--;
    (void)pthread_cond_signal(&s->turn);
    (void)pthread_mutex_unlock(&s->lock);
}

// Ends the scan; a page that the thread reads ends first.
void marrow_store_scan_stop(struct marrow_store_scan *s) {
    (void)pthread_mutex_lock(&s->lock);
    s->quit = 1;
    (void)pthread_cond_signal(&s->turn);
    (void)pthread_mutex_unlock(&s->lock);
    (void)pthread_join(s->thread, NULL);
    scan_free(s);
}
