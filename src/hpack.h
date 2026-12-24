#ifndef MF_HPACK_H
#define MF_HPACK_H

#include <stddef.h>

/* A single header field (name and value, NUL-terminated strings). */
typedef struct {
    const char *name;
    const char *value;
} HHeader;

/* Dynamic table entry (same layout as HHeader). */
typedef struct {
    const char *name;
    const char *value;
} HDynamicEntry;

/* HPACK table: static entries (RFC 7541 Appendix A) plus a bounded
 * dynamic list. static_table is indexed 0..60; an entry at position i
 * has HPACK index i+1. Dynamic entries start at index 62. */
typedef struct {
    HHeader static_table[61];
    HDynamicEntry *dynamic;
    size_t dynamic_count;
    size_t dynamic_cap;
    size_t dynamic_max_entries;
} Hpack;

void hpack_init(Hpack *h, size_t dynamic_max_entries);
void hpack_destroy(Hpack *h);

/* Find (name,value) in static then dynamic. Returns the 1-based HPACK
 * index (static index i => i+1; dynamic entry i => 61+i+1), or -1. */
int hpack_find(const Hpack *h, const char *name, const char *value);

/* Add (name,value) with incremental indexing: if (name,value) is
 * already present, return its index without adding a duplicate.
 * Otherwise append to the dynamic table, dropping the oldest entry
 * (FIFO) if the table is at capacity. Returns the new 1-based index
 * or -1 on allocation failure. */
int hpack_add(Hpack *h, const char *name, const char *value);

/* Decode an HPACK header block into HHeader array.
 * Supports indexed header fields and literal indexed-name fields (plain text).
 * Returns 0 on success with *outcount set, -1 on error.
 * Output headers point at static_table memory (do not free out[i].name/value). */
int hpack_decode(const Hpack *h, const char *data, size_t len,
                 HHeader *out, size_t outcap, size_t *outcount);

/* Validate HTTP/2 request pseudo-headers (RFC 9113 §8.3).
 * Required: :method, :path, :scheme, :authority (each at most once).
 * Forbidden: connection, proxy-connection, keep-alive,
 * transfer-encoding, upgrade. te is allowed only with value
 * "trailers". Returns 0 on success, -1 on violation. */
int hpack_validate_headers(const HHeader *headers, size_t count);

#endif
