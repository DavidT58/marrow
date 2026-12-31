// SPDX-License-Identifier: Apache-2.0
// Copies RocksDB-owned memory into caller-owned buffers with explicit lengths, and makes the
// system calls of the files beside the RocksDB files.
// Every RocksDB pointer is released here or by the caller; no caller buffer is retained.
// Storage policy lives in Blood.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <nmmintrin.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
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

// Kind 0 holds block bytes, kind 1 undo records.
static void file_name(char name[32], uint8_t kind, uint32_t number) {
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
