/* QPACK header compression (RFC 9204).
 *
 * See qpack.h for API notes. The static table below is RFC 9204 Appendix A
 * (99 entries, zero-based). String literals and prefixed integers share the
 * RFC 7541 primitives in hpack.c (hpack.c exposes the generalized N-bit
 * prefix string helpers added for QPACK).
 */
#include "qpack.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* ---------- RFC 9204 Appendix A static table ---------- */

typedef struct {
    const char *name;
    const char *value;
} QStatic;

static const QStatic qpack_static[QPACK_STATIC_COUNT] = {
    { ":authority", "" },
    { ":path", "/" },
    { "age", "0" },
    { "content-disposition", "" },
    { "content-length", "0" },
    { "cookie", "" },
    { "date", "" },
    { "etag", "" },
    { "if-modified-since", "" },
    { "if-none-match", "" },
    { "last-modified", "" },
    { "link", "" },
    { "location", "" },
    { "referer", "" },
    { "set-cookie", "" },
    { ":method", "CONNECT" },
    { ":method", "DELETE" },
    { ":method", "GET" },
    { ":method", "HEAD" },
    { ":method", "OPTIONS" },
    { ":method", "POST" },
    { ":method", "PUT" },
    { ":scheme", "http" },
    { ":scheme", "https" },
    { ":status", "103" },
    { ":status", "200" },
    { ":status", "304" },
    { ":status", "404" },
    { ":status", "503" },
    { "accept", "*/*" },
    { "accept", "application/dns-message" },
    { "accept-encoding", "gzip, deflate, br" },
    { "accept-ranges", "bytes" },
    { "access-control-allow-headers", "cache-control" },
    { "access-control-allow-headers", "content-type" },
    { "access-control-allow-origin", "*" },
    { "cache-control", "max-age=0" },
    { "cache-control", "max-age=2592000" },
    { "cache-control", "max-age=604800" },
    { "cache-control", "no-cache" },
    { "cache-control", "no-store" },
    { "cache-control", "public, max-age=31536000" },
    { "content-encoding", "br" },
    { "content-encoding", "gzip" },
    { "content-type", "application/dns-message" },
    { "content-type", "application/javascript" },
    { "content-type", "application/json" },
    { "content-type", "application/x-www-form-urlencoded" },
    { "content-type", "image/gif" },
    { "content-type", "image/jpeg" },
    { "content-type", "image/png" },
    { "content-type", "text/css" },
    { "content-type", "text/html; charset=utf-8" },
    { "content-type", "text/plain" },
    { "content-type", "text/plain;charset=utf-8" },
    { "range", "bytes=0-" },
    { "strict-transport-security", "max-age=31536000" },
    { "strict-transport-security", "max-age=31536000; includesubdomains" },
    { "strict-transport-security", "max-age=31536000; includesubdomains; preload" },
    { "vary", "accept-encoding" },
    { "vary", "origin" },
    { "x-content-type-options", "nosniff" },
    { "x-xss-protection", "1; mode=block" },
    { ":status", "100" },
    { ":status", "204" },
    { ":status", "206" },
    { ":status", "302" },
    { ":status", "400" },
    { ":status", "403" },
    { ":status", "421" },
    { ":status", "425" },
    { ":status", "500" },
    { "accept-language", "" },
    { "access-control-allow-credentials", "FALSE" },
    { "access-control-allow-credentials", "TRUE" },
    { "access-control-allow-headers", "*" },
    { "access-control-allow-methods", "get" },
    { "access-control-allow-methods", "get, post, options" },
    { "access-control-allow-methods", "options" },
    { "access-control-expose-headers", "content-length" },
    { "access-control-request-headers", "content-type" },
    { "access-control-request-method", "get" },
    { "access-control-request-method", "post" },
    { "alt-svc", "clear" },
    { "authorization", "" },
    { "content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'" },
    { "early-data", "1" },
    { "expect-ct", "" },
    { "forwarded", "" },
    { "if-range", "" },
    { "origin", "" },
    { "purpose", "prefetch" },
    { "server", "" },
    { "timing-allow-origin", "*" },
    { "upgrade-insecure-requests", "1" },
    { "user-agent", "" },
    { "x-forwarded-for", "" },
    { "x-frame-options", "deny" },
    { "x-frame-options", "sameorigin" },
};

/* Precomputed lookup data for the static table (generated from the table
 * above): lengths avoid strlen in the hot encoder path and a small hash
 * keeps name lookup O(1) instead of scanning all 99 entries per field. */
static const uint8_t qpack_static_nlen[99] = {
    10, 5, 3, 19, 14, 6, 4, 4, 17, 13, 13, 4, 8, 7, 10, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 6, 6, 15, 13, 28, 28, 27, 13, 13, 13, 13, 13, 13, 16, 16, 12, 12, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 5, 25, 25, 25, 4, 4, 22, 16, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    15, 32, 32, 28, 28, 28, 28, 29, 30, 29, 29, 7, 13, 23, 10, 9, 9, 8, 6, 7, 6, 19, 25, 10,
    15, 15, 15,
};
static const uint8_t qpack_static_vlen[99] = {
    0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 6, 3, 4, 7, 4, 3, 4, 5,
    3, 3, 3, 3, 3, 3, 23, 17, 5, 13, 12, 1, 9, 15, 14, 8, 8, 24, 2, 4, 23, 22, 16, 33,
    9, 10, 9, 8, 24, 10, 24, 8, 16, 35, 44, 15, 6, 7, 13, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    0, 5, 4, 1, 3, 18, 7, 14, 12, 3, 4, 5, 0, 53, 1, 0, 0, 0, 0, 8, 0, 1, 1, 0,
    0, 4, 10,
};
static const int16_t qpack_same_next[99] = {
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 16, 17, 18, 19, 20, 21, -1, 23, -1,
    25, 26, 27, 28, 63, 30, -1, -1, -1, 34, 75, -1, 37, 38, 39, 40, 41, -1, 43, -1, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, -1, -1, 57, 58, -1, 60, -1, -1, -1, 64, 65, 66, 67, 68, 69, 70, 71, -1,
    -1, 74, -1, -1, 77, 78, -1, -1, -1, 82, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, 98, -1,
};
typedef struct {
    const char *name;
    uint8_t len;
    uint8_t first;
} QPackUniqueName;
static const QPackUniqueName qpack_unique_names[52] = {
    { ":authority", 10, 0 },
    { ":path", 5, 1 },
    { "age", 3, 2 },
    { "content-disposition", 19, 3 },
    { "content-length", 14, 4 },
    { "cookie", 6, 5 },
    { "date", 4, 6 },
    { "etag", 4, 7 },
    { "if-modified-since", 17, 8 },
    { "if-none-match", 13, 9 },
    { "last-modified", 13, 10 },
    { "link", 4, 11 },
    { "location", 8, 12 },
    { "referer", 7, 13 },
    { "set-cookie", 10, 14 },
    { ":method", 7, 15 },
    { ":scheme", 7, 22 },
    { ":status", 7, 24 },
    { "accept", 6, 29 },
    { "accept-encoding", 15, 31 },
    { "accept-ranges", 13, 32 },
    { "access-control-allow-headers", 28, 33 },
    { "access-control-allow-origin", 27, 35 },
    { "cache-control", 13, 36 },
    { "content-encoding", 16, 42 },
    { "content-type", 12, 44 },
    { "range", 5, 55 },
    { "strict-transport-security", 25, 56 },
    { "vary", 4, 59 },
    { "x-content-type-options", 22, 61 },
    { "x-xss-protection", 16, 62 },
    { "accept-language", 15, 72 },
    { "access-control-allow-credentials", 32, 73 },
    { "access-control-allow-methods", 28, 76 },
    { "access-control-expose-headers", 29, 79 },
    { "access-control-request-headers", 30, 80 },
    { "access-control-request-method", 29, 81 },
    { "alt-svc", 7, 83 },
    { "authorization", 13, 84 },
    { "content-security-policy", 23, 85 },
    { "early-data", 10, 86 },
    { "expect-ct", 9, 87 },
    { "forwarded", 9, 88 },
    { "if-range", 8, 89 },
    { "origin", 6, 90 },
    { "purpose", 7, 91 },
    { "server", 6, 92 },
    { "timing-allow-origin", 19, 93 },
    { "upgrade-insecure-requests", 25, 94 },
    { "user-agent", 10, 95 },
    { "x-forwarded-for", 15, 96 },
    { "x-frame-options", 15, 97 },
};
static const int16_t qpack_unique_next[52] = {
    -1, -1, -1, 47, -1, -1, -1, 21, 34, -1, -1, -1, -1, 20, -1, 24, -1, -1, -1, -1, -1, -1, -1, -1,
    50, -1, 46, -1, -1, -1, 51, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    -1, -1, -1, -1,
};
static const int16_t qpack_name_buckets[256] = {
    -1, 45, -1, 37, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 31, -1,
    -1, -1, -1, -1, -1, 4, -1, -1, -1, 27, -1, -1, -1, -1, -1, 36, -1, 18, -1, -1, -1, -1, 1, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, 14, -1, -1, -1, -1, -1, 43, -1, -1, -1, -1, -1, -1, 28, -1, -1,
    30, -1, -1, 40, -1, -1, -1, 44, -1, -1, -1, -1, -1, -1, -1, -1, -1, 6, -1, -1, 3, -1, -1, -1,
    -1, -1, -1, -1, -1, -1, 13, -1, -1, 11, 16, 10, -1, -1, -1, -1, 41, -1, -1, -1, -1, -1, -1, 9,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 48, -1, -1, 15, -1, -1, -1, 32, -1, -1, -1,
    35, -1, -1, -1, -1, 25, -1, -1, -1, 19, -1, -1, 2, -1, -1, -1, -1, -1, -1, -1, -1, -1, 12, -1,
    -1, 8, -1, 42, 33, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 38, 5,
    7, -1, -1, -1, -1, -1, -1, -1, -1, 29, -1, -1, -1, 23, -1, -1, -1, -1, 26, -1, -1, -1, -1, 17,
    -1, -1, -1, -1, 39, -1, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 22, -1, 49, -1,
    -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
};
const char *qpack_static_name(size_t index, size_t *len) {
    if (index >= QPACK_STATIC_COUNT) return NULL;
    if (len) *len = qpack_static_nlen[index];
    return qpack_static[index].name;
}

const char *qpack_static_value(size_t index, size_t *len) {
    if (index >= QPACK_STATIC_COUNT) return NULL;
    if (len) *len = qpack_static_vlen[index];
    return qpack_static[index].value;
}

int qpack_static_find_name(const char *name, size_t name_len) {
    uint32_t h = 2166136261u;
    size_t i;
    int16_t id;
    if (!name && name_len) return -1;
    for (i = 0; i < name_len; i++)
        h = (h ^ (uint8_t)name[i]) * 16777619u;
    id = qpack_name_buckets[h & 255u];
    while (id >= 0) {
        const QPackUniqueName *u = &qpack_unique_names[id];
        if (u->len == name_len &&
            (name_len == 0 || memcmp(u->name, name, name_len) == 0))
            return u->first;
        id = qpack_unique_next[id];
    }
    return -1;
}

int qpack_static_find(const char *name, size_t name_len,
                      const char *value, size_t value_len) {
    int idx;
    if (!name && name_len) return -1;
    if (!value && value_len) return -1;
    idx = qpack_static_find_name(name, name_len);
    while (idx >= 0) {
        if (qpack_static_vlen[idx] == value_len &&
            (value_len == 0 ||
             memcmp(qpack_static[idx].value, value, value_len) == 0))
            return idx;
        idx = qpack_same_next[idx];
    }
    return -1;
}

/* ---------- helpers ---------- */

static char *qp_dup(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    if (n) memcpy(p, s, n);
    p[n] = 0;
    return p;
}

/* Integers with incomplete-input reporting: 0 ok, -1 invalid, -2 need more. */
static int qp_try_int(const uint8_t *d, size_t len, size_t *pos,
                      unsigned prefix_bits, uint64_t *out) {
    size_t p = *pos;
    uint64_t mask, result;
    unsigned m = 0;
    if (MF_UNLIKELY(!d || !pos || !out || prefix_bits < 1 || prefix_bits > 8))
        return -1;
    if (p >= len) return -2;
    mask = ((uint64_t)1 << prefix_bits) - 1;
    result = (uint64_t)(d[p] & mask);
    p++;
    if (MF_LIKELY(result < mask)) { *pos = p; *out = result; return 0; }
    for (;;) {
        uint8_t b;
        uint64_t add;
        if (p >= len) return -2;
        if (m > 56) return -1;
        b = d[p++];
        add = (uint64_t)(b & 0x7fu);
        if (m >= 64 || (m > 0 && add > (UINT64_MAX >> m))) return -1;
        add <<= m;
        if (result > UINT64_MAX - add) return -1;
        result += add;
        if (!(b & 0x80u)) break;
        m += 7;
    }
    *pos = p;
    *out = result;
    return 0;
}

/* N-bit prefix string literal with incomplete-input reporting. */
static int qp_try_str(const uint8_t *d, size_t len, size_t *pos,
                      unsigned nbits, size_t max_bytes,
                      char **out, size_t *out_len) {
    size_t start = *pos, p = *pos;
    uint64_t n = 0;
    int r;
    if (p >= len) return -2;
    r = qp_try_int(d, len, &p, nbits - 1, &n);
    if (r) return r;
    if (n > (uint64_t)(len - p)) return -2;
    if (hpack_decode_str_nbits(d, len, &start, nbits, out, out_len,
                               max_bytes) != 0)
        return -1;
    *pos = p + (size_t)n;
    return 0;
}

/* ---------- dynamic table ---------- */

static void qp_entry_free(QpackEntry *e) {
    free(e->name);
    free(e->value);
    memset(e, 0, sizeof(*e));
}

void qpack_decoder_init(QpackDecoder *dec, size_t max_capacity) {
    if (!dec) return;
    memset(dec, 0, sizeof(*dec));
    dec->max_capacity = max_capacity;
}

void qpack_decoder_destroy(QpackDecoder *dec) {
    size_t i;
    if (!dec) return;
    for (i = 0; i < dec->count; i++) qp_entry_free(&dec->entries[i]);
    free(dec->entries);
    buffer_free(&dec->enc_pending);
    memset(dec, 0, sizeof(*dec));
}

static void qp_decoder_evict_one(QpackDecoder *dec) {
    if (dec->count == 0) return;
    dec->size -= dec->entries[0].size;
    qp_entry_free(&dec->entries[0]);
    dec->count--;
    if (dec->count)
        memmove(dec->entries, dec->entries + 1, dec->count * sizeof(*dec->entries));
}

static void qp_decoder_evict_to(QpackDecoder *dec, size_t limit) {
    while (dec->count && dec->size > limit)
        qp_decoder_evict_one(dec);
}

/* Copies name/value first (so references into entries that this insert
 * evicts remain valid), then evicts from the oldest end and appends. */
static int qp_decoder_insert(QpackDecoder *dec, const char *name, size_t nlen,
                             const char *value, size_t vlen) {
    size_t esize;
    char *nc, *vc;
    if (nlen > SIZE_MAX - vlen - 32) return -1;
    esize = nlen + vlen + 32;
    if (esize > dec->capacity) return -1;
    nc = qp_dup(name ? name : "", nlen);
    vc = qp_dup(value ? value : "", vlen);
    if (!nc || !vc) { free(nc); free(vc); return -1; }
    while (dec->count && dec->size > dec->capacity - esize)
        qp_decoder_evict_one(dec);
    if (dec->count == dec->cap) {
        size_t newcap = dec->cap ? dec->cap * 2 : 8;
        QpackEntry *ne = realloc(dec->entries, newcap * sizeof(*ne));
        if (!ne) { free(nc); free(vc); return -1; }
        dec->entries = ne;
        dec->cap = newcap;
    }
    dec->entries[dec->count].name = nc;
    dec->entries[dec->count].name_len = nlen;
    dec->entries[dec->count].value = vc;
    dec->entries[dec->count].value_len = vlen;
    dec->entries[dec->count].size = esize;
    dec->count++;
    dec->size += esize;
    dec->insert_count++;
    return 0;
}

static int qp_dynamic_relative(const QpackDecoder *dec, uint64_t rel,
                               const QpackEntry **out) {
    if (rel >= dec->count) return -1;
    *out = &dec->entries[dec->count - 1 - (size_t)rel];
    return 0;
}

static int qp_dynamic_absolute(const QpackDecoder *dec, uint64_t abs,
                               const QpackEntry **out) {
    uint64_t first = dec->insert_count - (uint64_t)dec->count;
    if (abs < first || abs >= dec->insert_count) return -1;
    *out = &dec->entries[(size_t)(abs - first)];
    return 0;
}

/* Parse one encoder-stream instruction. Returns 0, -2 incomplete, -1 error.
 * On -2/-1 *pos is left at the start of the instruction. */
static int qp_parse_encoder_instr(QpackDecoder *dec, const uint8_t *d,
                                  size_t len, size_t *pos) {
    size_t p = *pos;
    uint8_t b;
    if (p >= len) return -2;
    b = d[p];
    if (b & 0x80u) {
        /* Insert With Name Reference: 1 T NameIndex(6+) ValueString */
        int is_static = (b & 0x40u) != 0;
        uint64_t idx, rel;
        char *value = NULL;
        size_t value_len = 0;
        const QpackEntry *src = NULL;
        const char *name;
        size_t name_len;
        int r;
        if (dec->capacity == 0) return -1;
        r = qp_try_int(d, len, &p, 6, &idx);
        if (r) return r;
        if (is_static) {
            if (idx >= QPACK_STATIC_COUNT) return -1;
            name = qpack_static_name((size_t)idx, &name_len);
        } else {
            rel = idx;
            if (qp_dynamic_relative(dec, rel, &src) != 0) return -1;
            name = src->name;
            name_len = src->name_len;
        }
        r = qp_try_str(d, len, &p, 8, dec->capacity, &value, &value_len);
        if (r) return r;
        r = qp_decoder_insert(dec, name, name_len, value, value_len);
        free(value);
        if (r != 0) return -1;
        *pos = p;
        return 0;
    }
    if ((b & 0xc0u) == 0x40u) {
        /* Insert With Literal Name: 01 H NameLen(5+) Name ValueString */
        char *name = NULL, *value = NULL;
        size_t name_len = 0, value_len = 0;
        int r;
        if (dec->capacity == 0) return -1;
        r = qp_try_str(d, len, &p, 6, dec->capacity, &name, &name_len);
        if (r) return r;
        r = qp_try_str(d, len, &p, 8, dec->capacity, &value, &value_len);
        if (r) { free(name); return r; }
        r = qp_decoder_insert(dec, name, name_len, value, value_len);
        free(name);
        free(value);
        if (r != 0) return -1;
        *pos = p;
        return 0;
    }
    if ((b & 0xe0u) == 0x20u) {
        /* Set Dynamic Table Capacity: 001 Capacity(5+) */
        uint64_t cap;
        int r = qp_try_int(d, len, &p, 5, &cap);
        if (r) return r;
        if (cap > (uint64_t)dec->max_capacity) return -1;
        dec->capacity = (size_t)cap;
        qp_decoder_evict_to(dec, dec->capacity);
        *pos = p;
        return 0;
    }
    {
        /* Duplicate: 000 Index(5+) */
        uint64_t rel;
        const QpackEntry *src = NULL;
        int r;
        if (dec->capacity == 0) return -1;
        r = qp_try_int(d, len, &p, 5, &rel);
        if (r) return r;
        if (qp_dynamic_relative(dec, rel, &src) != 0) return -1;
        if (qp_decoder_insert(dec, src->name, src->name_len,
                              src->value, src->value_len) != 0)
            return -1;
        *pos = p;
        return 0;
    }
}

int qpack_decoder_feed_encoder(QpackDecoder *dec,
                               const uint8_t *data, size_t len) {
    size_t pos = 0;
    if (MF_UNLIKELY(!dec || (!data && len))) return -1;
    if (MF_UNLIKELY(dec->failed)) return -1;
    /* Bound partially-received encoder-stream instructions: a peer must not
     * be able to grow this buffer indefinitely by announcing a huge string
     * length and trickling bytes. */
    if (len > 64u * 1024u || dec->enc_pending.len > 64u * 1024u - len) {
        dec->failed = 1;
        return -1;
    }
    if (len && buffer_append(&dec->enc_pending, data, len)) {
        dec->failed = 1;
        return -1;
    }
    while (MF_LIKELY(pos < dec->enc_pending.len)) {
        int r = qp_parse_encoder_instr(dec,
                                       (const uint8_t *)dec->enc_pending.data,
                                       dec->enc_pending.len, &pos);
        if (r == -2) break;
        if (r < 0) {
            dec->failed = 1;
            return -1;
        }
    }
    if (pos > 0) {
        size_t left = dec->enc_pending.len - pos;
        if (left)
            memmove(dec->enc_pending.data, dec->enc_pending.data + pos, left);
        dec->enc_pending.len = left;
    }
    return 0;
}

size_t qpack_decoder_encoder_pending(const QpackDecoder *dec) {
    return dec ? dec->enc_pending.len : 0;
}

/* ---------- field section decoding ---------- */

static int qp_emit(HHeader *out, size_t outcap, size_t *count,
                   size_t *list_size, size_t max_list_size,
                   const char *name, size_t name_len,
                   const char *value, size_t value_len) {
    size_t add;
    char *n, *v;
    if (*count >= outcap) return -1;
    if (name_len > SIZE_MAX - value_len - 32) return -1;
    add = name_len + value_len + 32;
    if (max_list_size &&
        (add > max_list_size || *list_size > max_list_size - add))
        return -1;
    n = qp_dup(name ? name : "", name_len);
    v = qp_dup(value ? value : "", value_len);
    if (!n || !v) { free(n); free(v); return -1; }
    out[*count].name = n;
    out[*count].name_len = name_len;
    out[*count].value = v;
    out[*count].value_len = value_len;
    (*count)++;
    *list_size += add;
    return 0;
}

int qpack_decoder_decode_section(QpackDecoder *dec,
                                 const uint8_t *block, size_t block_len,
                                 HHeader *out, size_t outcap,
                                 size_t *outcount, size_t max_list_size,
                                 uint64_t *req_insert_count) {
    size_t pos = 0, count = 0, list_size = 0;
    uint64_t enc_req = 0, delta = 0, req = 0, base = 0;
    size_t maxb;
    int sign;

    if (outcount) *outcount = 0;
    if (!dec || !block || !out || !outcount || dec->failed) return -1;
    maxb = max_list_size ? max_list_size : QPACK_MAX_FIELD_BYTES;

    {
        size_t tmp = 0;
        if (hpack_decode_int(block, block_len, &pos, 8, &tmp) != 0)
            return -1;
        enc_req = (uint64_t)tmp;
        if (pos >= block_len) return -1;
        sign = (block[pos] & 0x80u) != 0;
        if (hpack_decode_int(block, block_len, &pos, 7, &tmp) != 0)
            return -1;
        delta = (uint64_t)tmp;
    }

    if (enc_req == 0) {
        req = 0;
    } else {
        uint64_t max_entries = (uint64_t)(dec->max_capacity / 32);
        uint64_t full_range, max_value, max_wrapped, r;
        if (max_entries == 0) return -1;
        full_range = max_entries * 2;
        if (enc_req > full_range) return -1;
        if (dec->insert_count > UINT64_MAX - max_entries) return -1;
        max_value = dec->insert_count + max_entries;
        max_wrapped = (max_value / full_range) * full_range;
        r = max_wrapped + (enc_req - 1);
        if (r > max_value) {
            if (r <= full_range) return -1;
            r -= full_range;
        }
        if (r == 0) return -1;
        req = r;
    }
    if (sign) {
        if (req <= delta) return -1;
        base = req - delta - 1;
    } else {
        if (req > UINT64_MAX - delta) return -1;
        base = req + delta;
    }
    if (req_insert_count) *req_insert_count = req;
    if (req > dec->insert_count) return QPACK_ERR_BLOCKED;

    while (MF_LIKELY(pos < block_len)) {
        uint8_t b = block[pos];
        if (b & 0x80u) {
            /* Indexed Field Line: 1 T Index(6+) */
            int is_static = (b & 0x40u) != 0;
            uint64_t idx = 0;
            const QpackEntry *e = NULL;
            size_t itmp = 0;
            if (hpack_decode_int(block, block_len, &pos, 6, &itmp) != 0)
                goto fail;
            idx = (uint64_t)itmp;
            if (is_static) {
                if (idx >= QPACK_STATIC_COUNT) goto fail;
                if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                            qpack_static[idx].name,
                            strlen(qpack_static[idx].name),
                            qpack_static[idx].value,
                            strlen(qpack_static[idx].value)) != 0)
                    goto fail;
            } else {
                uint64_t abs;
                if (base == 0 || idx >= base) goto fail;
                abs = base - 1 - idx;
                if (qp_dynamic_absolute(dec, abs, &e) != 0) goto fail;
                if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                            e->name, e->name_len, e->value, e->value_len) != 0)
                    goto fail;
            }
        } else if ((b & 0xc0u) == 0x40u) {
            /* Literal Field Line with Name Reference: 01 N T NameIdx(4+) */
            int is_static = (b & 0x10u) != 0;
            uint64_t idx = 0;
            const char *name;
            size_t name_len;
            const QpackEntry *e = NULL;
            char *val = NULL;
            size_t val_len = 0, itmp = 0;
            if (hpack_decode_int(block, block_len, &pos, 4, &itmp) != 0)
                goto fail;
            idx = (uint64_t)itmp;
            if (is_static) {
                if (idx >= QPACK_STATIC_COUNT) goto fail;
                name = qpack_static[idx].name;
                name_len = strlen(name);
            } else {
                uint64_t abs;
                if (base == 0 || idx >= base) goto fail;
                abs = base - 1 - idx;
                if (qp_dynamic_absolute(dec, abs, &e) != 0) goto fail;
                name = e->name;
                name_len = e->name_len;
            }
            if (hpack_decode_str_nbits(block, block_len, &pos, 8,
                                       &val, &val_len, maxb) != 0)
                goto fail;
            if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                        name, name_len, val, val_len) != 0) {
                free(val);
                goto fail;
            }
            free(val);
        } else if ((b & 0xf0u) == 0x10u) {
            /* Indexed Field Line with Post-Base Index: 0001 Index(4+) */
            uint64_t idx = 0, abs;
            const QpackEntry *e = NULL;
            size_t itmp = 0;
            if (hpack_decode_int(block, block_len, &pos, 4, &itmp) != 0)
                goto fail;
            idx = (uint64_t)itmp;
            if (idx > UINT64_MAX - base) goto fail;
            abs = base + idx;
            if (qp_dynamic_absolute(dec, abs, &e) != 0) goto fail;
            if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                        e->name, e->name_len, e->value, e->value_len) != 0)
                goto fail;
        } else if ((b & 0xf0u) == 0x00u) {
            /* Literal Field Line with Post-Base Name Reference:
             * 0000 N NameIdx(3+) ValueString */
            uint64_t idx = 0, abs;
            const QpackEntry *e = NULL;
            char *val = NULL;
            size_t val_len = 0, itmp = 0;
            if (hpack_decode_int(block, block_len, &pos, 3, &itmp) != 0)
                goto fail;
            idx = (uint64_t)itmp;
            if (idx > UINT64_MAX - base) goto fail;
            abs = base + idx;
            if (qp_dynamic_absolute(dec, abs, &e) != 0) goto fail;
            if (hpack_decode_str_nbits(block, block_len, &pos, 8,
                                       &val, &val_len, maxb) != 0)
                goto fail;
            if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                        e->name, e->name_len, val, val_len) != 0) {
                free(val);
                goto fail;
            }
            free(val);
        } else if ((b & 0xe0u) == 0x20u) {
            /* Literal Field Line with Literal Name:
             * 001 N H NameLen(3+) Name ValueString */
            char *name = NULL, *val = NULL;
            size_t name_len = 0, val_len = 0;
            if (hpack_decode_str_nbits(block, block_len, &pos, 4,
                                       &name, &name_len, maxb) != 0)
                goto fail;
            if (hpack_decode_str_nbits(block, block_len, &pos, 8,
                                       &val, &val_len, maxb) != 0) {
                free(name);
                goto fail;
            }
            if (qp_emit(out, outcap, &count, &list_size, max_list_size,
                        name, name_len, val, val_len) != 0) {
                free(name);
                free(val);
                goto fail;
            }
            free(name);
            free(val);
        } else {
            goto fail;
        }
    }
    *outcount = count;
    return 0;
fail:
    hpack_headers_free(out, count);
    *outcount = 0;
    return -1;
}

/* ---------- decoder stream instructions (us -> peer encoder) ---------- */

static int qp_append_int(Buffer *out, uint8_t high_bits,
                         unsigned prefix_bits, uint64_t value) {
    uint8_t tmp[16];
    int n;
    if (value > (uint64_t)SIZE_MAX) return -1;
    n = hpack_encode_int(tmp, sizeof(tmp), high_bits, prefix_bits,
                         (size_t)value);
    if (n < 0) return -1;
    return buffer_append(out, tmp, (size_t)n);
}

int qpack_encode_section_ack(Buffer *out, uint64_t stream_id) {
    if (!out) return -1;
    return qp_append_int(out, 0x80u, 7, stream_id);
}

int qpack_encode_stream_cancel(Buffer *out, uint64_t stream_id) {
    if (!out) return -1;
    return qp_append_int(out, 0x40u, 6, stream_id);
}

int qpack_encode_insert_count_increment(Buffer *out, uint64_t increment) {
    if (!out || increment == 0) return -1;
    return qp_append_int(out, 0x00u, 6, increment);
}

/* ---------- dynamic encoder ---------- */

#define QPACK_ENC_MAX_CAPACITY  (64u * 1024u)
#define QPACK_ENC_TABLE_LIMIT   4096u
#define QPACK_ENC_BLOCKED_MAX   16u
#define QPACK_ENC_PENDING_MAX   32u
#define QPACK_ENC_PENDING_INS   32u

enum { QPA_STATIC = 0, QPA_DYN_INDEX, QPA_LIT_SNAME, QPA_LIT_LNAME };

typedef struct {
    int kind;
    uint64_t val;
    int no_index;
} QpackAction;

typedef struct QpackPending {
    struct QpackPending *next;
    uint64_t stream_id;
    uint64_t req_ic;
    uint64_t *abs;
    size_t nabs;
} QpackPending;

void qpack_encoder_init(QpackEncoder *enc) {
    if (!enc) return;
    memset(enc, 0, sizeof(*enc));
}

void qpack_encoder_destroy(QpackEncoder *enc) {
    size_t i;
    QpackPending *p;
    if (!enc) return;
    for (i = 0; i < enc->count; i++) qp_entry_free(&enc->entries[i]);
    free(enc->entries);
    free(enc->refs);
    p = (QpackPending *)enc->pending;
    while (p) {
        QpackPending *next = p->next;
        free(p->abs);
        free(p);
        p = next;
    }
    buffer_free(&enc->dec_pending);
    buffer_free(&enc->stream);
    memset(enc, 0, sizeof(*enc));
}

static void qp_enc_evict_oldest(QpackEncoder *enc) {
    if (!enc || enc->count == 0) return;
    enc->size -= enc->entries[0].size;
    qp_entry_free(&enc->entries[0]);
    enc->count--;
    if (enc->count) {
        memmove(enc->entries, enc->entries + 1,
                enc->count * sizeof(*enc->entries));
        if (enc->refs)
            memmove(enc->refs, enc->refs + 1,
                    enc->count * sizeof(*enc->refs));
    }
    if (enc->refs) enc->refs[enc->count] = 0;
}

static uint64_t qp_enc_oldest_abs(const QpackEncoder *enc) {
    return enc->insert_count - (uint64_t)enc->count;
}

static int qp_enc_stream_pending(const QpackEncoder *enc, uint64_t stream_id) {
    const QpackPending *p = (const QpackPending *)enc->pending;
    while (p) {
        if (p->stream_id == stream_id) return 1;
        p = p->next;
    }
    return 0;
}

static size_t qp_enc_blocked_streams(const QpackEncoder *enc) {
    const QpackPending *p = (const QpackPending *)enc->pending;
    uint64_t ids[QPACK_ENC_PENDING_MAX];
    size_t nids = 0;
    while (p) {
        if (p->req_ic > enc->known_received) {
            size_t j;
            int seen = 0;
            for (j = 0; j < nids; j++)
                if (ids[j] == p->stream_id) { seen = 1; break; }
            if (!seen && nids < QPACK_ENC_PENDING_MAX) ids[nids++] = p->stream_id;
        }
        p = p->next;
    }
    return nids;
}

static int qp_enc_can_block(const QpackEncoder *enc, uint64_t stream_id) {
    uint64_t limit;
    if (!enc || stream_id == QPACK_NO_STREAM) return 0;
    if (enc->peer_blocked_streams == 0) return 0;
    if (enc->pending_count >= QPACK_ENC_PENDING_MAX) return 0;
    if (qp_enc_stream_pending(enc, stream_id)) return 1;
    limit = enc->peer_blocked_streams;
    if (limit > QPACK_ENC_BLOCKED_MAX) limit = QPACK_ENC_BLOCKED_MAX;
    return qp_enc_blocked_streams(enc) < limit;
}

static void qp_enc_ref_inc(QpackEncoder *enc, uint64_t abs) {
    uint64_t first;
    size_t idx;
    if (!enc || enc->count == 0 || !enc->refs) return;
    first = enc->insert_count - (uint64_t)enc->count;
    if (abs < first || abs >= enc->insert_count) return;
    idx = (size_t)(abs - first);
    if (idx < enc->count && enc->refs[idx] != UINT16_MAX) enc->refs[idx]++;
}

static void qp_enc_ref_dec(QpackEncoder *enc, uint64_t abs) {
    uint64_t first;
    size_t idx;
    if (!enc || enc->count == 0 || !enc->refs) return;
    first = enc->insert_count - (uint64_t)enc->count;
    if (abs < first || abs >= enc->insert_count) return;
    idx = (size_t)(abs - first);
    if (idx < enc->count && enc->refs[idx] > 0) enc->refs[idx]--;
}

static void qp_enc_drop_record(QpackEncoder *enc, QpackPending **link) {
    QpackPending *rec = *link;
    size_t i;
    if (!rec) return;
    *link = rec->next;
    for (i = 0; i < rec->nabs; i++) qp_enc_ref_dec(enc, rec->abs[i]);
    free(rec->abs);
    free(rec);
    if (enc->pending_count) enc->pending_count--;
}

static QpackPending *qp_enc_add_pending(QpackEncoder *enc,
                                        uint64_t stream_id, uint64_t req_ic,
                                        const uint64_t *abs, size_t nabs) {
    QpackPending *rec = calloc(1, sizeof(*rec));
    size_t i;
    if (!rec) return NULL;
    if (nabs) {
        rec->abs = malloc(nabs * sizeof(*rec->abs));
        if (!rec->abs) { free(rec); return NULL; }
        memcpy(rec->abs, abs, nabs * sizeof(*rec->abs));
    }
    rec->stream_id = stream_id;
    rec->req_ic = req_ic;
    rec->nabs = nabs;
    if (!enc->pending) {
        enc->pending = rec;
    } else {
        QpackPending *p = (QpackPending *)enc->pending;
        while (p->next) p = p->next;
        p->next = rec;
    }
    enc->pending_count++;
    for (i = 0; i < nabs; i++) qp_enc_ref_inc(enc, abs[i]);
    return rec;
}

int qpack_encoder_set_peer_settings(QpackEncoder *enc, uint64_t max_capacity,
                                    uint64_t blocked_streams) {
    uint64_t maxc;
    size_t target;
    if (!enc || enc->failed) return -1;
    maxc = max_capacity > QPACK_ENC_MAX_CAPACITY
               ? QPACK_ENC_MAX_CAPACITY : max_capacity;
    enc->max_capacity = maxc;
    enc->peer_blocked_streams = blocked_streams > QPACK_ENC_BLOCKED_MAX
                                    ? QPACK_ENC_BLOCKED_MAX : blocked_streams;
    target = (size_t)maxc;
    if (target > QPACK_ENC_TABLE_LIMIT) target = QPACK_ENC_TABLE_LIMIT;
    if (target < 32) target = 0;
    if (target != enc->capacity) {
        uint8_t hdr[16];
        int n;
        while (enc->count && enc->size > target) {
            if (enc->refs && enc->refs[0] > 0) break;
            qp_enc_evict_oldest(enc);
        }
        if (enc->size > target) target = enc->size;
        n = hpack_encode_int(hdr, sizeof(hdr), 0x20u, 5, target);
        if (n < 0 || buffer_append(&enc->stream, hdr, (size_t)n) != 0) {
            enc->failed = 1;
            return -1;
        }
        enc->capacity = target;
    }
    return 0;
}

int qpack_encoder_take_stream(QpackEncoder *enc, Buffer *out) {
    if (!enc || !out) return -1;
    if (enc->stream.len) {
        if (buffer_append(out, enc->stream.data ? enc->stream.data : "",
                          enc->stream.len) != 0)
            return -1;
        enc->stream.len = 0;
        if (enc->stream.data) enc->stream.data[0] = 0;
    }
    return 0;
}

static int qp_refs_contains(const uint64_t *refs, size_t n, uint64_t abs) {
    size_t i;
    for (i = 0; i < n; i++)
        if (refs[i] == abs) return 1;
    return 0;
}

/* Insert (name,value) into the encoder dynamic table if capacity and
 * eviction rules allow. Emits the encoder-stream instruction. Returns 1 when
 * inserted (*abs_out set), 0 when skipped, -1 on fatal failure. */
static int qp_enc_insert(QpackEncoder *enc, const char *name, size_t nlen,
                         const char *value, size_t vlen, int use_huffman,
                         const uint64_t *cur_refs, size_t cur_nrefs,
                         uint64_t *abs_out) {
    size_t esize, need;
    int sidx, n;
    uint8_t hdr[16];
    Buffer ins = {0};
    char *nc, *vc;

    if (!enc || enc->capacity < 32 || enc->failed) return 0;
    if (!name || nlen == 0) return 0;
    if (nlen > SIZE_MAX - vlen - 32) return 0;
    esize = nlen + vlen + 32;
    if (esize > enc->capacity) return 0;
    if (enc->insert_count - enc->known_received >= QPACK_ENC_PENDING_INS)
        return 0;
    need = enc->size + esize;
    while (need > enc->capacity) {
        uint64_t oldest;
        if (enc->count == 0) return 0;
        oldest = qp_enc_oldest_abs(enc);
        if (oldest >= enc->known_received) return 0;
        if (enc->refs && enc->refs[0] != 0) return 0;
        if (qp_refs_contains(cur_refs, cur_nrefs, oldest)) return 0;
        need -= enc->entries[0].size;
        qp_enc_evict_oldest(enc);
    }
    sidx = qpack_static_find_name(name, nlen);
    if (sidx >= 0) {
        n = hpack_encode_int(hdr, sizeof(hdr), 0xC0u, 6, (size_t)sidx);
        if (n < 0 || buffer_append(&ins, hdr, (size_t)n) != 0 ||
            hpack_encode_str_nbits(&ins, 0, 8, value, vlen,
                                   use_huffman) != 0) {
            buffer_free(&ins);
            enc->failed = 1;
            return -1;
        }
    } else {
        if (hpack_encode_str_nbits(&ins, 0x40u, 6, name, nlen,
                                   use_huffman) != 0 ||
            hpack_encode_str_nbits(&ins, 0, 8, value, vlen,
                                   use_huffman) != 0) {
            buffer_free(&ins);
            enc->failed = 1;
            return -1;
        }
    }
    nc = qp_dup(name, nlen);
    vc = qp_dup(value ? value : "", vlen);
    if (!nc || !vc) {
        free(nc); free(vc); buffer_free(&ins);
        enc->failed = 1;
        return -1;
    }
    if (enc->count == enc->cap) {
        size_t newcap = enc->cap ? enc->cap * 2 : 8;
        QpackEntry *ne = realloc(enc->entries, newcap * sizeof(*ne));
        uint16_t *nr;
        if (!ne) {
            free(nc); free(vc); buffer_free(&ins);
            enc->failed = 1;
            return -1;
        }
        enc->entries = ne;
        nr = realloc(enc->refs, newcap * sizeof(*nr));
        if (!nr) {
            free(nc); free(vc); buffer_free(&ins);
            enc->failed = 1;
            return -1;
        }
        enc->refs = nr;
        enc->cap = newcap;
        enc->refs_cap = newcap;
    }
    if (ins.len && buffer_append(&enc->stream, ins.data ? ins.data : "",
                                 ins.len) != 0) {
        free(nc); free(vc); buffer_free(&ins);
        enc->failed = 1;
        return -1;
    }
    buffer_free(&ins);
    enc->entries[enc->count].name = nc;
    enc->entries[enc->count].name_len = nlen;
    enc->entries[enc->count].value = vc;
    enc->entries[enc->count].value_len = vlen;
    enc->entries[enc->count].size = esize;
    if (enc->refs) enc->refs[enc->count] = 0;
    enc->count++;
    enc->size += esize;
    enc->insert_count++;
    if (abs_out) *abs_out = enc->insert_count - 1;
    return 1;
}

static int qp_enc_find_exact(const QpackEncoder *enc,
                             const char *name, size_t nlen,
                             const char *value, size_t vlen,
                             uint64_t *abs_out) {
    size_t i;
    uint64_t first;
    if (!enc || enc->count == 0) return 0;
    first = enc->insert_count - (uint64_t)enc->count;
    for (i = enc->count; i > 0; i--) {
        const QpackEntry *e = &enc->entries[i - 1];
        if (e->name_len == nlen && e->value_len == vlen &&
            (nlen == 0 || memcmp(e->name, name, nlen) == 0) &&
            (vlen == 0 || memcmp(e->value, value, vlen) == 0)) {
            *abs_out = first + (uint64_t)(i - 1);
            return 1;
        }
    }
    return 0;
}

int qpack_encode_section_stream(QpackEncoder *enc, uint64_t stream_id,
                                Buffer *out, const HpackField *fields,
                                size_t count, int use_huffman) {
    QpackAction acts_stack[32];
    uint64_t refs_stack[32];
    QpackAction *acts = NULL;
    uint64_t *curr_refs = NULL;
    size_t curr_nrefs = 0;
    size_t i, max_entries;
    uint64_t req_ic = 0;
    int track_ok, block_ok, dyn_ok;
    if (!enc || enc->failed || !out || (!fields && count)) return -1;
    track_ok = enc->pending_count < QPACK_ENC_PENDING_MAX &&
               stream_id != QPACK_NO_STREAM;
    dyn_ok = track_ok && enc->capacity >= 32;
    block_ok = track_ok && qp_enc_can_block(enc, stream_id);
    if (count) {
        if (count <= 32) acts = acts_stack;
        else {
            acts = calloc(count, sizeof(*acts));
            if (!acts) return -1;
        }
    }
    if (dyn_ok && count) {
        if (count <= 32) curr_refs = refs_stack;
        else {
            curr_refs = malloc(count * sizeof(*curr_refs));
            if (!curr_refs) {
                if (acts != acts_stack) free(acts);
                return -1;
            }
        }
    }
#define QP_FREE_ENC_TMP() do { \
        if (curr_refs && curr_refs != refs_stack) free(curr_refs); \
        if (acts && acts != acts_stack) free(acts); \
    } while (0)
    for (i = 0; i < count; i++) {
        const HpackField *f = &fields[i];
        size_t nl = f->name ? f->name_len : 0;
        size_t vl = f->value ? f->value_len : 0;
        int exact, nidx;
        uint64_t abs_idx = 0;
        acts[i].no_index = f->no_index ? 1 : 0;
        exact = qpack_static_find(f->name, nl, f->value, vl);
        if (exact >= 0) {
            acts[i].kind = QPA_STATIC;
            acts[i].val = (uint64_t)exact;
            continue;
        }
        nidx = qpack_static_find_name(f->name, nl);
        if (dyn_ok && !f->no_index) {
            if (qp_enc_find_exact(enc, f->name, nl, f->value ? f->value : "",
                                  vl, &abs_idx)) {
                if (abs_idx < enc->known_received || block_ok) {
                    acts[i].kind = QPA_DYN_INDEX;
                    acts[i].val = abs_idx;
                    curr_refs[curr_nrefs++] = abs_idx;
                    if (abs_idx + 1 > req_ic) req_ic = abs_idx + 1;
                    continue;
                }
            } else if (nl && f->name) {
                int ins = qp_enc_insert(enc, f->name, nl,
                                        f->value ? f->value : "", vl,
                                        use_huffman, curr_refs, curr_nrefs,
                                        &abs_idx);
                if (ins < 0) {
                    QP_FREE_ENC_TMP();
                    return -1;
                }
                if (ins > 0 &&
                    (abs_idx < enc->known_received || block_ok)) {
                    acts[i].kind = QPA_DYN_INDEX;
                    acts[i].val = abs_idx;
                    curr_refs[curr_nrefs++] = abs_idx;
                    if (abs_idx + 1 > req_ic) req_ic = abs_idx + 1;
                    continue;
                }
            }
        }
        if (nidx >= 0) {
            acts[i].kind = QPA_LIT_SNAME;
            acts[i].val = (uint64_t)nidx;
        } else {
            acts[i].kind = QPA_LIT_LNAME;
        }
    }
    if (req_ic > 0) {
        max_entries = (size_t)(enc->max_capacity / 32);
        if (max_entries == 0) {
            QP_FREE_ENC_TMP();
            enc->failed = 1;
            return -1;
        }
        {
            uint64_t full_range = (uint64_t)max_entries * 2;
            if (qp_append_int(out, 0, 8, (req_ic % full_range) + 1) != 0 ||
                qp_append_int(out, 0, 7, 0) != 0) {
                QP_FREE_ENC_TMP();
                return -1;
            }
        }
    } else if (qp_append_int(out, 0, 8, 0) != 0 ||
               qp_append_int(out, 0, 7, 0) != 0) {
        QP_FREE_ENC_TMP();
        return -1;
    }
    for (i = 0; i < count; i++) {
        const HpackField *f = &fields[i];
        size_t nl = f->name ? f->name_len : 0;
        size_t vl = f->value ? f->value_len : 0;
        int r = -1;
        switch (acts[i].kind) {
        case QPA_STATIC:
            r = qp_append_int(out, 0xC0u, 6, acts[i].val);
            break;
        case QPA_DYN_INDEX: {
            uint64_t rel;
            if (acts[i].val >= req_ic) { r = -1; break; }
            rel = req_ic - 1 - acts[i].val;
            r = qp_append_int(out, 0x80u, 6, rel);
            break;
        }
        case QPA_LIT_SNAME: {
            uint8_t hb = (uint8_t)(0x40u | 0x10u |
                                   (acts[i].no_index ? 0x20u : 0));
            if (qp_append_int(out, hb, 4, acts[i].val) == 0 &&
                hpack_encode_str_nbits(out, 0, 8, f->value, vl,
                                       use_huffman) == 0)
                r = 0;
            break;
        }
        case QPA_LIT_LNAME: {
            uint8_t hb = (uint8_t)(0x20u |
                                   (acts[i].no_index ? 0x10u : 0));
            if (hpack_encode_str_nbits(out, hb, 4, f->name, nl,
                                       use_huffman) == 0 &&
                hpack_encode_str_nbits(out, 0, 8, f->value, vl,
                                       use_huffman) == 0)
                r = 0;
            break;
        }
        }
        if (r != 0) {
            QP_FREE_ENC_TMP();
            return -1;
        }
    }
    if (curr_nrefs > 0) {
        if (!qp_enc_add_pending(enc, stream_id, req_ic, curr_refs,
                                curr_nrefs)) {
            QP_FREE_ENC_TMP();
            enc->failed = 1;
            return -1;
        }
    }
    QP_FREE_ENC_TMP();
#undef QP_FREE_ENC_TMP
    return 0;
}
int qpack_encode_section(QpackEncoder *enc, Buffer *out,
                         const HpackField *fields, size_t count,
                         int use_huffman) {
    return qpack_encode_section_stream(enc, QPACK_NO_STREAM, out, fields,
                                       count, use_huffman);
}

/* Validate/apply decoder-stream instructions from the peer. */
int qpack_encoder_feed_decoder(QpackEncoder *enc,
                               const uint8_t *data, size_t len) {
    size_t pos = 0;
    if (!enc || (!data && len)) return -1;
    if (enc->failed) return -1;
    if (len > 64u * 1024u || enc->dec_pending.len > 64u * 1024u - len) {
        enc->failed = 1;
        return -1;
    }
    if (len && buffer_append(&enc->dec_pending, data, len)) {
        enc->failed = 1;
        return -1;
    }
    while (pos < enc->dec_pending.len) {
        size_t p = pos;
        uint8_t b = enc->dec_pending.data[p];
        uint64_t v = 0;
        unsigned prefix = (b & 0x80u) ? 7 : 6;
        int r = qp_try_int((const uint8_t *)enc->dec_pending.data,
                           enc->dec_pending.len, &p, prefix, &v);
        if (r == -2) break;
        if (r < 0) { enc->failed = 1; return -1; }
        if ((b & 0x80u) != 0) {
            QpackPending **pp = (QpackPending **)&enc->pending;
            QpackPending *found = NULL;
            QpackPending **found_link = NULL;
            while (*pp) {
                if ((*pp)->stream_id == v) {
                    found = *pp;
                    found_link = pp;
                    break;
                }
                pp = &(*pp)->next;
            }
            if (!found) {
                enc->failed = 1;
                return -1;
            }
            if (found->req_ic > enc->known_received)
                enc->known_received = found->req_ic;
            qp_enc_drop_record(enc, found_link);
            if (enc->known_received > enc->insert_count) {
                enc->failed = 1;
                return -1;
            }
        } else if ((b & 0xc0u) == 0x40u) {
            QpackPending **pp = (QpackPending **)&enc->pending;
            while (*pp) {
                if ((*pp)->stream_id == v)
                    qp_enc_drop_record(enc, pp);
                else
                    pp = &(*pp)->next;
            }
        } else {
            if (v == 0 || enc->known_received > UINT64_MAX - v ||
                enc->known_received + v > enc->insert_count) {
                enc->failed = 1;
                return -1;
            }
            enc->known_received += v;
        }
        pos = p;
    }
    if (pos > 0) {
        size_t left = enc->dec_pending.len - pos;
        if (left)
            memmove(enc->dec_pending.data, enc->dec_pending.data + pos, left);
        enc->dec_pending.len = left;
    }
    return 0;
}
