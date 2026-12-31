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
rocksdb_writeoptions_t *rocksdb_writeoptions_create(void);
void rocksdb_writeoptions_set_sync(rocksdb_writeoptions_t *options, unsigned char value);
void rocksdb_writeoptions_destroy(rocksdb_writeoptions_t *options);
void rocksdb_write(rocksdb_t *db, const rocksdb_writeoptions_t *options, rocksdb_writebatch_t *batch, char **error);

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

// Mode 0 reads, mode 1 writes into an existing file, mode 2 creates an empty one.
int64_t marrow_store_file_open(int32_t dir, uint8_t kind, uint32_t number, uint8_t mode) {
    char name[32];
    file_name(name, kind, number);
    int flags = mode == 0 ? O_RDONLY : mode == 1 ? O_WRONLY : O_WRONLY | O_CREAT | O_TRUNC;
    int fd = openat(dir, name, flags | O_CLOEXEC, 0644);
    return fd < 0 ? -errno : fd;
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

// CRC-32C. The build targets x86-64-v3, which has the instruction.
__attribute__((target("sse4.2"))) uint32_t marrow_store_crc32c(const uint8_t *data, size_t len) {
    uint64_t crc = 0xffffffffu;
    for (; len >= 8; data += 8, len -= 8) {
        uint64_t word;
        memcpy(&word, data, 8);
        crc = _mm_crc32_u64(crc, word);
    }
    for (; len != 0; data++, len--) crc = _mm_crc32_u8((uint32_t)crc, *data);
    return (uint32_t)crc ^ 0xffffffffu;
}

uint64_t marrow_store_errno_text(int32_t code, uint8_t *out, size_t cap) {
    char text[128];
    const char *message = strerror_r(code, text, sizeof text);
    size_t len = strlen(message);
    if (len > cap) len = cap;
    if (len != 0) memcpy(out, message, len);
    return len;
}

// The thread of one store that makes its commits and checkpoint records durable, so that the loop
// does not wait for the disk: it syncs the files of a job and then writes its batch, synced. One
// job at a time. While one runs, the loop writes nothing to the database; it may read.
struct marrow_store_worker {
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t turn;
    rocksdb_t *db;
    rocksdb_writeoptions_t *write;
    // The job; its batch is NULL while there is none. A descriptor of -1 names nothing.
    rocksdb_writebatch_t *batch;
    int32_t blocks, undo, dir;
    int quit;
    // The result of the last job: a negated errno of a sync, or the message of a failed write.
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

static void *worker_run(void *arg) {
    struct marrow_store_worker *w = arg;
    (void)pthread_mutex_lock(&w->lock);
    for (;;) {
        while (w->batch == NULL && !w->quit) (void)pthread_cond_wait(&w->turn, &w->lock);
        if (w->batch == NULL) break;
        rocksdb_writebatch_t *batch = w->batch;
        int32_t files[2] = {w->blocks, w->undo};
        int32_t dir = w->dir;
        uint64_t given = w->given;
        (void)pthread_mutex_unlock(&w->lock);
        int64_t failed = 0;
        for (int i = 0; i < 2; i++) {
            if (files[i] < 0) continue;
            if (failed == 0 && fdatasync(files[i])) failed = -errno;
            (void)close(files[i]);
        }
        if (failed == 0 && dir >= 0 && fsync(dir)) failed = -errno;
        char *error = NULL;
        // A record must not reach the disk before the bytes that it names.
        if (failed == 0) rocksdb_write(w->db, w->write, batch, &error);
        uint64_t ns = monotonic_ns() - given;
        (void)pthread_mutex_lock(&w->lock);
        w->ns = ns;
        w->failed = failed;
        w->error = error;
        w->batch = NULL;
        (void)pthread_cond_broadcast(&w->turn);
    }
    (void)pthread_mutex_unlock(&w->lock);
    return NULL;
}

// NULL when the thread does not start.
struct marrow_store_worker *marrow_store_worker_start(rocksdb_t *db) {
    struct marrow_store_worker *w = calloc(1, sizeof *w);
    if (w == NULL) return NULL;
    w->db = db;
    w->write = rocksdb_writeoptions_create();
    rocksdb_writeoptions_set_sync(w->write, 1);
    (void)pthread_mutex_init(&w->lock, NULL);
    (void)pthread_cond_init(&w->turn, NULL);
    if (pthread_create(&w->thread, NULL, worker_run, w) != 0) {
        rocksdb_writeoptions_destroy(w->write);
        free(w);
        return NULL;
    }
    return w;
}

// Gives the idle worker a job. It closes the two files; dir, when not -1, is synced and stays open.
void marrow_store_worker_give(struct marrow_store_worker *w, rocksdb_writebatch_t *batch, int32_t blocks,
                              int32_t undo, int32_t dir) {
    (void)pthread_mutex_lock(&w->lock);
    w->batch = batch;
    w->blocks = blocks;
    w->undo = undo;
    w->dir = dir;
    w->given = monotonic_ns();
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
}

uint8_t marrow_store_worker_busy(struct marrow_store_worker *w) {
    (void)pthread_mutex_lock(&w->lock);
    uint8_t busy = w->batch != NULL;
    (void)pthread_mutex_unlock(&w->lock);
    return busy;
}

// Waits for the job to end. Returns 0 or a negated errno of a sync; *error takes the message of a
// failed write, to free with marrow_store_error_take.
int64_t marrow_store_worker_wait(struct marrow_store_worker *w, char **error) {
    (void)pthread_mutex_lock(&w->lock);
    while (w->batch != NULL) (void)pthread_cond_wait(&w->turn, &w->lock);
    int64_t failed = w->failed;
    *error = w->error;
    w->failed = 0;
    w->error = NULL;
    (void)pthread_mutex_unlock(&w->lock);
    return failed;
}

// After marrow_store_worker_wait: the time of the job that it took, from the give to its end.
uint64_t marrow_store_worker_ns(struct marrow_store_worker *w) { return w->ns; }

// Ends the thread of an idle worker.
void marrow_store_worker_stop(struct marrow_store_worker *w) {
    (void)pthread_mutex_lock(&w->lock);
    w->quit = 1;
    (void)pthread_cond_signal(&w->turn);
    (void)pthread_mutex_unlock(&w->lock);
    (void)pthread_join(w->thread, NULL);
    (void)pthread_cond_destroy(&w->turn);
    (void)pthread_mutex_destroy(&w->lock);
    rocksdb_writeoptions_destroy(w->write);
    free(w);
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
            if (failed == 0)
                failed = writer_piece(fd, w->buffers[i].data, w->buffers[i].offset, w->buffers[i].len, &allocated,
                                      &before, &before_len);
            (void)pthread_mutex_lock(&w->lock);
            w->writing = 0;
            w->first = (i + 1) % WRITER_BUFFERS;
            w->count--;
        } else {
            w->finishing = 0;
            uint64_t length = w->length;
            (void)pthread_mutex_unlock(&w->lock);
            // The file is cut to its length and made durable with its name.
            if (failed == 0 && (ftruncate(fd, (off_t)length) || fdatasync(fd) || fsync(w->dir))) failed = -errno;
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
