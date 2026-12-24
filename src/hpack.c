#include "hpack.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Static table: 61 predefined header fields from RFC 7541 Appendix A, Table 1.
 * Index 0 is unused (reserved); entries 1..61 are used.
 */
static const HHeader static_entries[61] = {
    {":authority", ""},        /* 1  */
    {":method", "GET"},        /* 2  */
    {":method", "POST"},       /* 3  */
    {":path", "/"},            /* 4  */
    {":path", "/index.html"}, /* 5  */
    {":scheme", "http"},       /* 6  */
    {":scheme", "https"},      /* 7  */
    {":status", "200"},        /* 8  */
    {":status", "204"},        /* 9  */
    {":status", "206"},        /* 10 */
    {":status", "304"},        /* 11 */
    {":status", "400"},        /* 12 */
    {":status", "404"},        /* 13 */
    {":status", "500"},        /* 14 */
    {"accept-charset", ""},    /* 15 */
    {"accept-encoding", "gzip, deflate"}, /* 16 */
    {"accept-language", ""},   /* 17 */
    {"accept-ranges", ""},     /* 18 */
    {"accept", ""},            /* 19 */
    {"access-control-allow-origin", ""}, /* 20 */
    {"age", ""},               /* 21 */
    {"allow", ""},             /* 22 */
    {"authorization", ""},     /* 23 */
    {"cache-control", ""},     /* 24 */
    {"content-disposition", ""}, /* 25 */
    {"content-encoding", ""},  /* 26 */
    {"content-language", ""},  /* 27 */
    {"content-length", ""},    /* 28 */
    {"content-location", ""},  /* 29 */
    {"content-range", ""},     /* 30 */
    {"content-type", ""},      /* 31 */
    {"cookie", ""},            /* 32 */
    {"date", ""},              /* 33 */
    {"etag", ""},              /* 34 */
    {"expect", ""},            /* 35 */
    {"expires", ""},           /* 36 */
    {"from", ""},              /* 37 */
    {"host", ""},              /* 38 */
    {"if-match", ""},          /* 39 */
    {"if-modified-since", ""}, /* 40 */
    {"if-none-match", ""},     /* 41 */
    {"if-range", ""},          /* 42 */
    {"if-unmodified-since", ""}, /* 43 */
    {"last-modified", ""},     /* 44 */
    {"link", ""},              /* 45 */
    {"location", ""},          /* 46 */
    {"max-forwards", ""},      /* 47 */
    {"proxy-authenticate", ""}, /* 48 */
    {"proxy-authorization", ""}, /* 49 */
    {"range", ""},             /* 50 */
    {"referer", ""},           /* 51 */
    {"refresh", ""},           /* 52 */
    {"retry-after", ""},       /* 53 */
    {"server", ""},            /* 54 */
    {"set-cookie", ""},        /* 55 */
    {"strict-transport-security", ""}, /* 56 */
    {"transfer-encoding", ""}, /* 57 */
    {"user-agent", ""},        /* 58 */
    {"vary", ""},              /* 59 */
    {"via", ""},               /* 60 */
    {":www-authenticate", ""}  /* 61 */
};

/* HPACK table: static entries + bounded dynamic list */
struct Hpack {
    HHeader static_table[61];  /* indices 0..60, 1-based HPACK index = i+1 */
    HDynamicEntry *dynamic;
    size_t dynamic_count;
    size_t dynamic_cap;
    size_t dynamic_max_entries;
};

/* Initialize HPACK table: copy static entries, allocate dynamic array */
void hpack_init(Hpack *h, size_t dynamic_max_entries) {
    memset(h, 0, sizeof(*h));
    for (size_t i = 0; i < 61; i++)
        h->static_table[i] = static_entries[i];
    h->dynamic_max_entries = dynamic_max_entries ? dynamic_max_entries : 16;
    h->dynamic_cap = h->dynamic_max_entries;
    h->dynamic = calloc(h->dynamic_cap, sizeof(*h->dynamic));
    if (!h->dynamic) return;
}

/* Destroy HPACK table: free dynamic array */
void hpack_destroy(Hpack *h) {
    for (size_t i = 0; i < h->dynamic_count; i++) {
        free(h->dynamic[i].name);
        free(h->dynamic[i].value);
    }
    free(h->dynamic);
    h->dynamic = NULL;
    h->dynamic_count = 0;
    h->dynamic_cap = 0;
}

/* Find (name,value) in static then dynamic. Returns 1-based index or -1. */
int hpack_find(const Hpack *h, const char *name, const char *value) {
    for (size_t i = 0; i < 61; i++) {
        if (!strcmp(h->static_table[i].name, name) &&
            !strcmp(h->static_table[i].value, value))
            return (int)(i + 1);  /* 1-based index */
    }
    for (size_t i = 0; i < h->dynamic_count; i++) {
        if (!strcmp(h->dynamic[i].name, name) &&
            !strcmp(h->dynamic[i].value, value))
            return (int)(61 + i + 1);
    }
    return -1;
}

/* Add (name,value) with incremental indexing.
 * Returns 1-based index or -1 on allocation failure. */
int hpack_add(Hpack *h, const char *name, const char *value) {
    int idx = hpack_find(h, name, value);
    if (idx != -1)
        return idx;  /* already present */

    /* If at capacity, drop oldest dynamic entry (FIFO) */
    if (h->dynamic_count >= h->dynamic_max_entries) {
        /* Shift left to remove oldest (index 0) */
        free(h->dynamic[0].name);
        free(h->dynamic[0].value);
        for (size_t i = 0; i < h->dynamic_count - 1; i++)
            h->dynamic[i] = h->dynamic[i + 1];
        h->dynamic_count--;
    }

    /* Grow if needed */
    if (h->dynamic_count == h->dynamic_cap) {
        size_t new_cap = h->dynamic_cap * 2;
        HDynamicEntry *nd = realloc(h->dynamic, new_cap * sizeof(*h->dynamic));
        if (!nd) return -1;
        h->dynamic = nd;
        h->dynamic_cap = new_cap;
    }

    /* Add new entry */
    h->dynamic[h->dynamic_count].name = strdup(name);
    h->dynamic[h->dynamic_count].value = strdup(value);
    if (!h->dynamic[h->dynamic_count].name || !h->dynamic[h->dynamic_count].value) {
        free(h->dynamic[h->dynamic_count].name);
        free(h->dynamic[h->dynamic_count].value);
        return -1;
    }
    h->dynamic_count++;
    return (int)(61 + h->dynamic_count);  /* 1-based index */
}

/* Decode an HPACK header block into HHeader array.
 * Supports plain-text string literals with indexed names (no Huffman yet).
 * Returns 0 on success with *outcount set, -1 on error.
 * Output headers point at static_table memory (do not free out[i].name/value). */
int hpack_decode(const Hpack *h, const char *data, size_t len,
                 HHeader *out, size_t outcap, size_t *outcount) {
    *outcount = 0;
    size_t i = 0;
    uint8_t idx;
    while (i < len) {
        uint8_t hdr = (uint8_t)data[i++];
        if (hdr & 0x80) { /* Indexed Header Field: 1 TTTTTTTT */
            idx = hdr & 0x7F; /* 7-bit index (1-60) */
            if (idx == 0 || idx > 61) return -1; /* invalid */
            idx--; /* to 0-based static */
            if (*outcount >= outcap) return -1;
            out[*outcount].name = h->static_table[idx].name;
            out[*outcount].value = h->static_table[idx].value;
            *outcount += 1;
            continue;
        }
        if ((hdr & 0xF0) == 0x10) { /* Literal Header Field with Incremental Indexing: 0001xxxx */
            uint8_t name_idx = hdr & 0x0F; /* 4-bit index (1-15) */
            if (name_idx == 0 || name_idx > 61) return -1;
            idx = name_idx - 1;
            if (*outcount >= outcap) return -1;
            out[*outcount].name = h->static_table[idx].name;
            if (i >= len) return -1;
            uint8_t val_len = (uint8_t)data[i++];
            if (i + val_len > len) return -1;
            for (size_t j = 0; j < val_len; j++) { i++; }
            out[*outcount].value = (const char*)data + i;
            *outcount += 1;
            continue;
        }
        if ((hdr & 0xF0) == 0x00) { /* Literal Header Field without Indexing: 0000xxxx */
            uint8_t name_idx = hdr & 0x0F;
            if (name_idx == 0) return -1; /* New Name case: not yet supported */
            if (name_idx > 15) return -1;
            idx = name_idx - 1;
            if (*outcount >= outcap) return -1;
            out[*outcount].name = h->static_table[idx].name;
            if (i >= len) return -1;
            uint8_t val_len = (uint8_t)data[i++];
            if (i + val_len > len) return -1;
            for (size_t j = 0; j < val_len; j++) { i++; }
            out[*outcount].value = (const char*)data + i;
            *outcount += 1;
            continue;
        }
        return -1; /* unrecognized header encoding */
    }
    return 0;
}


/* Validate HTTP/2 request pseudo-headers (RFC 9113 §8.3) */
int hpack_validate_headers(const HHeader *headers, size_t count) {
    int seen_method = 0, seen_path = 0, seen_scheme = 0, seen_authority = 0;
    for (size_t i = 0; i < count; i++) {
        const char *n = headers[i].name;
        if (!n) continue;
        if (!strcmp(n, ":method")) seen_method = 1;
        else if (!strcmp(n, ":path")) seen_path = 1;
        else if (!strcmp(n, ":scheme")) seen_scheme = 1;
        else if (!strcmp(n, ":authority")) seen_authority = 1;
        else if (!strcmp(n, "connection") || !strcmp(n, "proxy-connection") ||
                 !strcmp(n, "keep-alive") || !strcmp(n, "transfer-encoding") ||
                 !strcmp(n, "upgrade"))
            return -1;
        else if (!strcmp(n, "te")) {
            if (!headers[i].value || strcmp(headers[i].value, "trailers"))
                return -1;
        }
    }
    if (!seen_method || !seen_path || !seen_scheme || !seen_authority)
        return -1;
    return 0;
}
