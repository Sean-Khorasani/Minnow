#ifndef MF_HPACK_H
#define MF_HPACK_H

#include "util.h"

typedef struct {
    const unsigned char *code;
    size_t len;
} HCodeEntry;

typedef struct HpackTable {
    HCodeEntry *entries;
    size_t capacity;      /* total slots */
    size_t used;
    size_t max_size;      /* negotiated max payload size */
} HpackTable;

void hpack_init(HpackTable *t, size_t max_size);
int hpack_encode(const char *text, HpackTable *table, void *out, size_t outlen);
int hpack_decode(const char *data, HpackTable *table, void *out, size_t outlen);

#endif
