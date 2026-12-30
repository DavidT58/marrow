// SPDX-License-Identifier: Apache-2.0
// Copies RocksDB-owned memory into caller-owned buffers with explicit lengths.
// Every RocksDB pointer is released here or by the caller; no caller buffer is retained.
// Storage policy lives in Blood.
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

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
