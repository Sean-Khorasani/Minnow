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

const char *qpack_static_name(size_t index, size_t *len) {
    if (index >= QPACK_STATIC_COUNT) return NULL;
    if (len) *len = strlen(qpack_static[index].name);
    return qpack_static[index].name;
}

const char *qpack_static_value(size_t index, size_t *len) {
    if (index >= QPACK_STATIC_COUNT) return NULL;
    if (len) *len = strlen(qpack_static[index].value);
    return qpack_static[index].value;
}

int qpack_static_find(const char *name, size_t name_len,
                      const char *value, size_t value_len) {
    size_t i;
    if (!name && name_len) return -1;
    if (!value && value_len) return -1;
    for (i = 0; i < QPACK_STATIC_COUNT; i++) {
        size_t nl = strlen(qpack_static[i].name);
        size_t vl = strlen(qpack_static[i].value);
        if (nl == name_len && vl == value_len &&
            (name_len == 0 || memcmp(qpack_static[i].name, name, name_len) == 0) &&
            (value_len == 0 || memcmp(qpack_static[i].value, value, value_len) == 0))
            return (int)i;
    }
    return -1;
}

int qpack_static_find_name(const char *name, size_t name_len) {
    size_t i;
    if (!name && name_len) return -1;
    for (i = 0; i < QPACK_STATIC_COUNT; i++) {
        size_t nl = strlen(qpack_static[i].name);
        if (nl == name_len &&
            (name_len == 0 || memcmp(qpack_static[i].name, name, name_len) == 0))
            return (int)i;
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

/* ---------- literal-only encoder ---------- */

void qpack_encoder_init(QpackEncoder *enc) {
    if (!enc) return;
    memset(enc, 0, sizeof(*enc));
}

void qpack_encoder_destroy(QpackEncoder *enc) {
    if (!enc) return;
    buffer_free(&enc->dec_pending);
    memset(enc, 0, sizeof(*enc));
}

int qpack_encode_section(QpackEncoder *enc, Buffer *out,
                         const HpackField *fields, size_t count,
                         int use_huffman) {
    size_t i;
    if (!enc || enc->failed || !out || (!fields && count)) return -1;
    /* Required Insert Count = 0; Base = 0 (sign 0, delta 0). */
    if (qp_append_int(out, 0, 8, 0) != 0) return -1;
    if (qp_append_int(out, 0, 7, 0) != 0) return -1;
    for (i = 0; i < count; i++) {
        const HpackField *f = &fields[i];
        size_t nl = f->name ? f->name_len : 0;
        size_t vl = f->value ? f->value_len : 0;
        int exact = qpack_static_find(f->name, nl, f->value, vl);
        if (exact >= 0) {
            /* Indexed Field Line, static table: 1 T Index(6+). */
            if (qp_append_int(out, 0xc0u, 6, (uint64_t)exact) != 0)
                return -1;
            continue;
        }
        {
            int nidx = qpack_static_find_name(f->name, nl);
            if (nidx >= 0) {
                /* Literal Field Line with Name Reference:
                 * 01 N T NameIdx(4+) ValueString */
                uint8_t hb = (uint8_t)(0x40u | 0x10u |
                                       (f->no_index ? 0x20u : 0));
                if (qp_append_int(out, hb, 4, (uint64_t)nidx) != 0)
                    return -1;
                if (hpack_encode_str_nbits(out, 0, 8, f->value, vl,
                                           use_huffman) != 0)
                    return -1;
            } else {
                /* Literal Field Line with Literal Name:
                 * 001 N H NameLen(3+) Name ValueString */
                uint8_t hb = (uint8_t)(0x20u | (f->no_index ? 0x10u : 0));
                if (hpack_encode_str_nbits(out, hb, 4, f->name, nl,
                                           use_huffman) != 0)
                    return -1;
                if (hpack_encode_str_nbits(out, 0, 8, f->value, vl,
                                           use_huffman) != 0)
                    return -1;
            }
        }
    }
    return 0;
}

/* Validate/drain decoder-stream instructions from the peer. */
int qpack_encoder_feed_decoder(QpackEncoder *enc,
                               const uint8_t *data, size_t len) {
    size_t pos = 0;
    if (!enc || (!data && len)) return -1;
    if (enc->failed) return -1;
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
        if ((b & 0xc0u) == 0x00u && v == 0) {
            /* Insert Count Increment must be non-zero. */
            enc->failed = 1;
            return -1;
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
