#include "http.h"
#include "simd.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(__x86_64__) && !defined(_M_X64) && !defined(__i386__)
ptrdiff_t mf_header_end(const char *data, size_t len) {
    return mf_header_end_c(data, len);
}
#endif

ptrdiff_t mf_header_end_c(const char *data, size_t len) {
    size_t i;
    if (len < 4) return -1;
    for (i = 0; i + 4 <= len; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n' &&
            data[i + 2] == '\r' && data[i + 3] == '\n') return (ptrdiff_t)(i + 4);
    }
    return -1;
}

static const uint64_t token_bits[4] = {
    0x3ff6cfa00000000ULL, 0x57ffffffc7fffffeULL, 0x0ULL, 0x0ULL
};
static const uint64_t hval_bad_lo = 0xfffffdffULL;
static const uint64_t hval_bad_hi = 0x8000000000000000ULL;

static inline int token_char(unsigned char c) {
    return (int)((token_bits[c >> 6] >> (c & 63)) & 1u);
}

static inline int header_value_bad(unsigned char c) {
    if (c >= 128) return 0;
    if (c < 64) return (int)((hval_bad_lo >> c) & 1u);
    return (int)((hval_bad_hi >> (c - 64)) & 1u);
}

static int slice_eq(Slice a, const char *text) {
    size_t n = strlen(text);
    return a.n == n && !memcmp(a.p, text, n);
}

static inline unsigned char ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
}

int slice_ieq(Slice a, const char *text) {
    size_t i = 0;
    /* Compare until the literal ends; avoids strlen on every header probe and
     * uses an inline ASCII fold rather than tolower(). */
    while (text[i]) {
        if (i >= a.n) return 0;
        if (ascii_lower((unsigned char)a.p[i]) !=
            ascii_lower((unsigned char)text[i]))
            return 0;
        i++;
    }
    return i == a.n;
}

/* Fast header-name classifier: one length switch + inline fold per line
 * instead of ~20 slice_ieq() probes for every request header. */
enum {
    HK_OTHER = 0,
    HK_HOST, HK_RANGE, HK_EXPECT, HK_PRAGMA, HK_REFERER,
    HK_IF_MATCH, HK_IF_RANGE, HK_PRIORITY,
    HK_CONNECTION, HK_USER_AGENT,
    HK_CONTENT_TYPE, HK_X_REQUEST_ID, HK_CACHE_CONTROL, HK_IF_NONE_MATCH,
    HK_DICTIONARY_ID,
    HK_CONTENT_LENGTH, HK_ACCEPT_ENCODING,
    HK_TRANSFER_ENCODING, HK_IF_MODIFIED_SINCE, HK_IF_UNMODIFIED_SINCE,
    HK_AVAILABLE_DICTIONARY
};

static inline int header_lit_eq(const char *p, const char *lit) {
    while (*lit) {
        /* all literals are lowercase ASCII; fold only the header byte */
        if (ascii_lower((unsigned char)*p++) != (unsigned char)*lit++)
            return 0;
    }
    return 1;
}

static int header_kind(const char *p, size_t n) {
    switch (n) {
    case 4:
        if (header_lit_eq(p, "host")) return HK_HOST;
        break;
    case 5:
        if (header_lit_eq(p, "range")) return HK_RANGE;
        break;
    case 6:
        if (header_lit_eq(p, "expect")) return HK_EXPECT;
        if (header_lit_eq(p, "pragma")) return HK_PRAGMA;
        break;
    case 7:
        if (header_lit_eq(p, "referer")) return HK_REFERER;
        break;
    case 8:
        if (header_lit_eq(p, "if-match")) return HK_IF_MATCH;
        if (header_lit_eq(p, "if-range")) return HK_IF_RANGE;
        if (header_lit_eq(p, "priority")) return HK_PRIORITY;
        break;
    case 10:
        if (header_lit_eq(p, "connection")) return HK_CONNECTION;
        if (header_lit_eq(p, "user-agent")) return HK_USER_AGENT;
        break;
    case 12:
        if (header_lit_eq(p, "content-type")) return HK_CONTENT_TYPE;
        if (header_lit_eq(p, "x-request-id")) return HK_X_REQUEST_ID;
        break;
    case 13:
        if (header_lit_eq(p, "cache-control")) return HK_CACHE_CONTROL;
        if (header_lit_eq(p, "if-none-match")) return HK_IF_NONE_MATCH;
        if (header_lit_eq(p, "dictionary-id")) return HK_DICTIONARY_ID;
        break;
    case 14:
        if (header_lit_eq(p, "content-length")) return HK_CONTENT_LENGTH;
        break;
    case 15:
        if (header_lit_eq(p, "accept-encoding")) return HK_ACCEPT_ENCODING;
        break;
    case 17:
        if (header_lit_eq(p, "transfer-encoding")) return HK_TRANSFER_ENCODING;
        if (header_lit_eq(p, "if-modified-since")) return HK_IF_MODIFIED_SINCE;
        break;
    case 19:
        if (header_lit_eq(p, "if-unmodified-since")) return HK_IF_UNMODIFIED_SINCE;
        break;
    case 20:
        if (header_lit_eq(p, "available-dictionary")) return HK_AVAILABLE_DICTIONARY;
        break;
    default:
        break;
    }
    return HK_OTHER;
}

static void connection_tokens(Slice value, int *do_close, int *keep_alive) {
    size_t i = 0;
    while (i < value.n) {
        size_t start, end;
        while (i < value.n &&
               (value.p[i] == ' ' || value.p[i] == '\t' ||
                value.p[i] == ','))
            i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start &&
               (value.p[end - 1] == ' ' || value.p[end - 1] == '\t'))
            end--;
        if (end - start == 5 && slice_ieq((Slice){value.p + start, 5},
                                          "close"))
            *do_close = 1;
        else if (end - start == 10 &&
                 slice_ieq((Slice){value.p + start, 10}, "keep-alive"))
            *keep_alive = 1;
    }
}

static int contains_token(Slice value, const char *token) {
    size_t i = 0;
    while (i < value.n) {
        size_t start, end;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' || value.p[i] == ',')) i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' || value.p[end - 1] == '\t')) end--;
        if (slice_ieq((Slice){value.p + start, end - start}, token)) return 1;
    }
    return 0;
}

void http_header_iter_init(const HttpRequest *request, const char *data,
                           HttpHeaderIter *iter) {
    const char *line_end = memchr(data, '\n', request->header_len);
    iter->p = line_end ? line_end + 1 : data + request->header_len;
    iter->end = data + request->header_len - 2;
}

int http_header_next(HttpHeaderIter *iter, Slice *name, Slice *value) {
    const char *colon, *line_end;
    if (iter->p >= iter->end) return 0;
    line_end = memchr(iter->p, '\n', (size_t)(iter->end - iter->p));
    if (!line_end) return 0;
    colon = memchr(iter->p, ':', (size_t)(line_end - iter->p));
    name->p = iter->p;
    name->n = (size_t)(colon - iter->p);
    value->p = colon + 1;
    value->n = (size_t)(line_end - value->p - 1);
    while (value->n && (*value->p == ' ' || *value->p == '\t')) { value->p++; value->n--; }
    while (value->n && (value->p[value->n - 1] == ' ' || value->p[value->n - 1] == '\t')) value->n--;
    iter->p = line_end + 1;
    return 1;
}

int http_header_hop(Slice name) {
    return slice_ieq(name, "connection") || slice_ieq(name, "proxy-connection") ||
           slice_ieq(name, "keep-alive") || slice_ieq(name, "te") ||
           slice_ieq(name, "trailer") || slice_ieq(name, "transfer-encoding") ||
           slice_ieq(name, "upgrade");
}

static int parse_chunk_size_line(const char *line, size_t n, size_t *out) {
    size_t i = 0, v = 0;
    if (!n) return -1;
    for (; i < n; i++) {
        unsigned char c = (unsigned char)line[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A') + 10;
        else break;
        if (v > (SIZE_MAX - d) / 16) return -1; /* size overflow */
        v = v * 16 + d;
    }
    if (i == 0) return -1; /* at least 1 HEXDIG */
    while (i < n && (line[i] == ' ' || line[i] == '\t')) i++; /* BWS before ext */
    if (i < n) {
        if (line[i] != ';') return -1; /* junk after chunk-size */
        for (; i < n; i++) {
            unsigned char c = (unsigned char)line[i];
            if ((c < 0x20 && c != '\t') || c == 0x7f) return -1;
        }
    }
    *out = v;
    return 0;
}

static int forbidden_trailer_name(Slice name) {
    return slice_ieq(name, "content-length") ||
           slice_ieq(name, "transfer-encoding") ||
           slice_ieq(name, "trailer") || slice_ieq(name, "host") ||
           slice_ieq(name, "connection") || slice_ieq(name, "keep-alive") ||
           slice_ieq(name, "upgrade");
}

/* RFC 9112 §7.1 chunked body decoder.
 * Pass 1 validates read-only and computes exact raw wire end and decoded
 * size (idempotent across partial-input retries — input untouched).
 * Pass 2 compacts decoded octets forward in place into data + header_len
 * (dst <= src always; trailers/pipelined bytes never overwritten). */
static int decode_chunked_body(HttpRequest *r, char *data, size_t len,
                               size_t max_body) {
    size_t p = r->header_len, dst_len = 0, tr_start = 0, tr_end = 0, raw_end = 0;

    for (;;) {
        const char *cr = memchr(data + p, '\r', len - p);
        size_t line_len, cs;
        if (!cr) return (len - p > 1024) ? 400 : 1;
        if (cr + 1 >= data + len) return 1;
        if (cr[1] != '\n') return 400; /* bare CR / bad line ending */
        line_len = (size_t)(cr - (data + p));
        if (!line_len || line_len > 1024) return 400;
        if (parse_chunk_size_line(data + p, line_len, &cs)) return 400;
        p += line_len + 2;
        if (cs == 0) {
            /* last-chunk CRLF seen: trailer-section + final CRLF */
            tr_start = p;
            for (;;) {
                const char *tcr = memchr(data + p, '\r', len - p);
                size_t tl;
                if (!tcr) return (len - p > 8192) ? 400 : 1;
                if (tcr + 1 >= data + len) return 1;
                if (tcr[1] != '\n') return 400;
                tl = (size_t)(tcr - (data + p));
                if (tl == 0) {
                    tr_end = p;
                    raw_end = (size_t)(tcr + 2 - data);
                    break;
                }
                if (tl > 8192) return 400;
                {
                    const char *ls = data + p;
                    size_t j, colon_idx = 0;
                    if (ls[0] == ' ' || ls[0] == '\t') return 400; /* obs-fold */
                    for (j = 0; j < tl && ls[j] != ':'; j++) {
                        if (!token_char((unsigned char)ls[j])) return 400;
                    }
                    if (j == 0 || j == tl) return 400; /* no colon / empty name */
                    colon_idx = j;
                    {
                        Slice tname = {(char *)ls, colon_idx};
                        if (forbidden_trailer_name(tname)) return 400;
                    }
                    j = colon_idx + 1;
                    while (j < tl && (ls[j] == ' ' || ls[j] == '\t')) j++;
                    while (tl > j && (ls[tl - 1] == ' ' || ls[tl - 1] == '\t')) tl--;
                    for (; j < tl; j++) {
                        unsigned char c = (unsigned char)ls[j];
                        if ((c < 0x20 && c != '\t') || c == 0x7f) return 400;
                    }
                    /* Restore full line span for trailers slice (use raw line). */
                }
                p = (size_t)(tcr + 2 - data);
            }
            break;
        }
        if (dst_len > max_body || cs > max_body - dst_len) return 413;
        if (cs > len - p || len - p - cs < 2) return 1;
        if (data[p + cs] != '\r' || data[p + cs + 1] != '\n') return 400;
        dst_len += cs;
        p += cs + 2;
    }

    /* Pass 2: compact payloads forward. Trailer bytes start at tr_start and
     * satisfy header_len + dst_len <= tr_start; pipelined data starts at raw_end. */
    {
        size_t sp = r->header_len, wp = r->header_len;
        for (;;) {
            const char *cr = memchr(data + sp, '\r', (size_t)(data + raw_end - (data + sp)));
            size_t line_len, cs;
            if (!cr) break; /* unreachable after Pass 1 */
            line_len = (size_t)(cr - (data + sp));
            if (parse_chunk_size_line(data + sp, line_len, &cs)) break;
            sp += line_len + 2;
            if (cs == 0) break;
            if (cs) memmove(data + wp, data + sp, cs);
            wp += cs;
            sp += cs + 2;
        }
    }
    r->body = data + r->header_len;
    r->body_len = dst_len;
    r->wire_len = raw_end;
    r->trailers = (Slice){(char *)(data + tr_start), tr_end - tr_start};
    return 0;
}

/* Structured-ish Cache-Control scanner that ignores commas inside quotes. */
static int cc_match_item(Slice item, const char *name, int check_zero_val) {
    size_t i = 0, nlen = strlen(name);
    while (i < item.n && (item.p[i] == ' ' || item.p[i] == '\t')) i++;
    if (item.n - i < nlen) return 0;
    for (size_t k = 0; k < nlen; k++) {
        char a = item.p[i + k], b = name[k];
        if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
        if (a != b) return 0;
    }
    i += nlen;
    while (i < item.n && (item.p[i] == ' ' || item.p[i] == '\t')) i++;
    if (i == item.n) return 1; /* bare directive name */
    if (item.p[i] != '=') return 0;
    if (!check_zero_val) return 0; /* name=value form for boolean directive */
    i++;
    while (i < item.n && (item.p[i] == ' ' || item.p[i] == '\t')) i++;
    /* Parse optional quoted "0". */
    if (i < item.n && item.p[i] == '"') {
        i++;
        if (i < item.n && item.p[i] == '0') {
            i++;
            if (i < item.n && item.p[i] == '"') {
                i++;
                while (i < item.n && (item.p[i] == ' ' || item.p[i] == '\t')) i++;
                return i == item.n;
            }
        }
        return 0;
    }
    if (i < item.n && item.p[i] == '0') {
        i++;
        while (i < item.n && (item.p[i] == ' ' || item.p[i] == '\t')) i++;
        return i == item.n;
    }
    return 0;
}

static int cache_control_no_cache(Slice v) {
    size_t i = 0;
    while (i < v.n) {
        size_t st = i, en;
        int in_q = 0;
        while (i < v.n) {
            char c = v.p[i];
            if (c == '"') in_q = !in_q;
            else if (c == ',' && !in_q) break;
            i++;
        }
        en = i;
        if (i < v.n && v.p[i] == ',') i++;
        Slice item = {v.p + st, en - st};
        if (cc_match_item(item, "no-cache", 0) ||
            cc_match_item(item, "no-store", 0) ||
            cc_match_item(item, "max-age", 1))
            return 1;
    }
    return 0;
}

int http_parse(HttpRequest *r, const char *data, size_t len,
               size_t max_header, size_t max_body) {
    ptrdiff_t end;
    const char *line_end, *p, *limit;
    size_t content_length = 0;
    int have_host = 0, have_length = 0, have_te = 0, have_cc = 0, pragma_nc = 0, close = 0, keep_alive = 0, have_ae = 0;
    memset(r, 0, sizeof(*r));
    if (len > max_header) {
        end = mf_header_end(data, max_header + 1);
        if (end < 0) return 431;
    }
    end = mf_header_end(data, len < max_header + 1 ? len : max_header + 1);
    if (end < 0) return len > max_header ? 431 : 1;
    r->header_len = (size_t)end;
    line_end = memchr(data, '\n', r->header_len);
    if (!line_end || line_end == data || line_end[-1] != '\r') return 400;
    if ((size_t)(line_end - data) > 8192) return 414;
    p = data;
    while (p < line_end && *p != ' ') p++;
    if (p == line_end) return 400;
    r->method = (Slice){data, (size_t)(p - data)};
    if (!r->method.n) return 400;
    { size_t i; for (i = 0; i < r->method.n; i++) if (!token_char((unsigned char)r->method.p[i])) return 400; }
    p++;
    r->target.p = p;
    while (p < line_end && *p != ' ') p++;
    r->target.n = (size_t)(p - r->target.p);
    if (!r->target.n || r->target.n > 8192) return 414;
    if (r->target.p[0] != '/' && !slice_eq(r->target, "*")) return 400;
    { size_t i; for (i = 0; i < r->target.n; i++) {
        unsigned char c = (unsigned char)r->target.p[i];
        if (c < 0x20 || c == 0x7f) return 400;
    } }
    if ((size_t)(line_end - p) != 10) return 400;
    if (!memcmp(p, " HTTP/1.1\r", 10)) r->minor = 1;
    else if (!memcmp(p, " HTTP/1.0\r", 10)) r->minor = 0;
    else return 505;
    limit = data + r->header_len - 2;
    p = line_end + 1;
    while (p < limit) {
        Slice name, value;
        const char *colon;
        size_t i;
        line_end = memchr(p, '\n', (size_t)(limit - p));
        if (!line_end || line_end == p || line_end[-1] != '\r') return 400;
        if (*p == ' ' || *p == '\t') return 400;
        colon = memchr(p, ':', (size_t)(line_end - p));
        if (!colon || colon == p) return 400;
        name = (Slice){p, (size_t)(colon - p)};
        {
            int hk = header_kind(name.p, name.n);
            if (hk == HK_OTHER) {
                for (i = 0; i < name.n; i++)
                    if (!token_char((unsigned char)name.p[i])) return 400;
            }
            value.p = colon + 1;
        value.n = (size_t)(line_end - value.p - 1);
        while (value.n && (*value.p == ' ' || *value.p == '\t')) { value.p++; value.n--; }
        while (value.n && (value.p[value.n - 1] == ' ' || value.p[value.n - 1] == '\t')) value.n--;
        for (i = 0; i < value.n; i++) {
            if (header_value_bad((unsigned char)value.p[i])) return 400;
        }
        switch (hk) {
        case HK_HOST:
            if (have_host++ || !value.n) return 400;
            r->host = value;
            break;
        case HK_CONTENT_LENGTH: {
            size_t n = 0;
            if (have_length++ || !value.n) return 400;
            for (i = 0; i < value.n; i++) {
                unsigned digit;
                if (!isdigit((unsigned char)value.p[i])) return 400;
                digit = (unsigned)(value.p[i] - '0');
                if (n > (SIZE_MAX - digit) / 10) return 400;
                n = n * 10 + digit;
            }
            content_length = n;
            break;
        }
        case HK_TRANSFER_ENCODING:
            if (have_te++ || !value.n) return 400;
            if (memchr(value.p, ',', value.n)) return 400; /* TE list ambiguous */
            if (!slice_ieq(value, "chunked")) return 501; /* non-chunked coding */
            r->chunked = 1;
            break;
        case HK_EXPECT:
            if (!value.n || !slice_ieq(value, "100-continue") || !r->minor)
                return 417;
            r->expect_continue = 1;
            break;
        case HK_CACHE_CONTROL:
            have_cc = 1;
            if (cache_control_no_cache(value)) r->cache_no_cache = 1;
            break;
        case HK_PRAGMA:
            if (contains_token(value, "no-cache")) pragma_nc = 1;
            break;
        case HK_CONNECTION:
            connection_tokens(value, &close, &keep_alive);
            break;
        case HK_IF_NONE_MATCH:
            r->if_none_match = value;
            break;
        case HK_IF_MATCH:
            if (!r->if_match.p) r->if_match = value;
            break;
        case HK_IF_MODIFIED_SINCE:
            if (!r->if_modified_since.p) r->if_modified_since = value;
            break;
        case HK_IF_UNMODIFIED_SINCE:
            if (!r->if_unmodified_since.p) r->if_unmodified_since = value;
            break;
        case HK_IF_RANGE:
            if (!r->if_range.p) r->if_range = value;
            break;
        case HK_RANGE:
            if (!r->range.p) r->range = value;
            break;
        case HK_ACCEPT_ENCODING:
            if (!have_ae++) { r->accept_encoding = value; r->has_accept_encoding = 1; }
            break;
        case HK_AVAILABLE_DICTIONARY:
            if (!r->available_dictionary.p) r->available_dictionary = value;
            break;
        case HK_DICTIONARY_ID:
            if (!r->dictionary_id.p) r->dictionary_id = value;
            break;
        case HK_CONTENT_TYPE:
            r->content_type = value;
            break;
        case HK_X_REQUEST_ID:
            if (!r->x_request_id.p) r->x_request_id = value;
            break;
        case HK_REFERER:
            if (!r->referer.p) r->referer = value;
            break;
        case HK_USER_AGENT:
            if (!r->user_agent.p) r->user_agent = value;
            break;
        case HK_PRIORITY: {
            size_t pi = 0;
            if (!value.n) return 400;
            while (pi < value.n && value.p[pi] == ' ') pi++;
            int urgency = 3; /* RFC 9218 §4 default urgency */
            int incremental = 0;
            if (pi < value.n && value.p[pi] == 'u') {
                pi++;
                if (pi >= value.n || value.p[pi] != '=') return 400;
                pi++;
                if (pi >= value.n || value.p[pi] < '0' || value.p[pi] > '7')
                    return 400;
                urgency = value.p[pi] - '0';
                pi++;
            } else if (pi < value.n && value.p[pi] >= '0' && value.p[pi] <= '7') {
                urgency = value.p[pi] - '0';
                pi++;
            }
            while (pi < value.n && value.p[pi] == ' ') pi++;
            if (pi < value.n && value.p[pi] == ';') {
                pi++;
                while (pi < value.n && value.p[pi] == ' ') pi++;
                if (pi + 2 <= value.n && value.p[pi] == 'i' && value.p[pi+1] == '=') {
                    pi += 2;
                    if (pi >= value.n || value.p[pi] < '0' || value.p[pi] > '9')
                        return 400;
                    incremental = value.p[pi] - '0';
                    pi++;
                } else if (pi + 11 <= value.n && !memcmp(value.p + pi, "incremental=", 12)) {
                    pi += 12;
                    if (pi >= value.n || value.p[pi] < '0' || value.p[pi] > '9')
                        return 400;
                    incremental = value.p[pi] - '0';
                    pi++;
                }
            }
            r->priority_urgency = urgency;
            r->priority_incremental = incremental;
            break;
        }
        default:
            break;
        }
        }
        p = line_end + 1;
    }
    if (r->minor && !have_host) return 400;
    if (have_te && have_length) return 400; /* RFC 9112 §6.3 TE+CL -> 400 */
    if (pragma_nc && !have_cc) r->cache_no_cache = 1; /* Pragma only w/o Cache-Control */
    if (!r->minor && (r->chunked || r->expect_continue)) return 400;
    if (r->chunked) {
        int cr = decode_chunked_body(r, (char *)data, len, max_body);
        if (cr) return cr;
        r->keep_alive = r->minor ? !close : keep_alive && !close;
        return 0;
    }
    if (content_length > max_body) return 413;
    if (content_length > SIZE_MAX - r->header_len) return 413;
    r->wire_len = r->header_len + content_length;
    if (len < r->wire_len) return 1;
    r->body = data + r->header_len;
    r->body_len = content_length;
    r->keep_alive = r->minor ? !close : keep_alive && !close;
    return 0;
}

static int hex_value(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int http_decode_path(Slice target, char *output, size_t cap, Slice *query) {
    size_t i = 0, out = 0, path_len = target.n;
    const char *q = memchr(target.p, '?', target.n);
    if (q) {
        path_len = (size_t)(q - target.p);
        query->p = q + 1;
        query->n = target.n - path_len - 1;
    } else {
        query->p = NULL;
        query->n = 0;
    }
    if (MF_UNLIKELY(!path_len || target.p[0] != '/')) return 400;
    while (MF_LIKELY(i < path_len)) {
        unsigned char c;
        size_t run = mf_scan_plain(target.p + i, path_len - i);
        if (MF_LIKELY(run != 0)) {
            if (MF_UNLIKELY(out + run >= cap)) return 414;
            memcpy(output + out, target.p + i, run);
            out += run;
            i += run;
            if (i == path_len) break;
        }
        c = (unsigned char)target.p[i++];
        if (MF_UNLIKELY(c == '%')) {
            int hi, lo;
            if (MF_UNLIKELY(i + 2 > path_len)) return 400;
            hi = hex_value((unsigned char)target.p[i]);
            lo = hex_value((unsigned char)target.p[i + 1]);
            if (MF_UNLIKELY(hi < 0 || lo < 0)) return 400;
            c = (unsigned char)((hi << 4) | lo);
            i += 2;
        }
        if (MF_UNLIKELY(!c || c < 0x20 || c == 0x7f || c == '\\')) return 400;
        if (c == '/') {
            size_t start = out;
            while (start && output[start - 1] != '/') start--;
            if (MF_UNLIKELY((out - start == 1 && output[start] == '.') ||
                            (out - start == 2 && output[start] == '.' &&
                             output[start + 1] == '.')))
                return 403;
        }
        if (MF_UNLIKELY(out + 1 >= cap)) return 414;
        output[out++] = (char)c;
    }
    if (out && output[out - 1] != '/') {
        size_t start = out;
        while (start && output[start - 1] != '/') start--;
        if ((out - start == 1 && output[start] == '.') ||
            (out - start == 2 && output[start] == '.' && output[start + 1] == '.')) return 403;
    }
    output[out] = 0;
    return 0;
}

static int ae_qvalue(const char *p, size_t n) {
    size_t i = 0;
    int whole, frac = 0, fdigits = 0;
    if (!n) return -1;
    if (p[0] == '"') {
        if (n < 2 || p[n - 1] != '"') return -1;
        p++; n -= 2;
    }
    while (i < n && (p[i] == ' ' || p[i] == '\t')) i++;
    n -= i;
    p += i; i = 0;
    while (n > i && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
    if (n - i < 1 || n - i > 5) return -1;
    if (p[i] != '0' && p[i] != '1') return -1;
    whole = p[i] - '0';
    i++;
    if (i < n) {
        if (p[i] != '.') return -1;
        i++;
        while (i < n) {
            if (p[i] < '0' || p[i] > '9') return -1;
            if (fdigits < 3) frac = frac * 10 + (p[i] - '0');
            else if (p[i] != '0') return -1;
            fdigits++;
            i++;
        }
        if (fdigits > 3) return -1;
        while (fdigits < 3) { frac *= 10; fdigits++; }
    }
    if (whole == 1) return frac == 0 ? 1000 : 0;
    return frac;
}

static int ae_tok_eq(const char *p, size_t n, const char *tok) {
    size_t tl = strlen(tok), i;
    if (n != tl) return 0;
    for (i = 0; i < n; i++) {
        char c = p[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
        if (c != tok[i]) return 0;
    }
    return 1;
}

void http_accept_encoding_parse(Slice value, int present, AcceptEncoding *out) {
    int identity = -1, gzip = -1, br = -1, zstd = -1, dcb = -1, dcz = -1, star = -1;
    size_t pos = 0;
    int any_token = 0;

    memset(out, 0, sizeof(*out));
    out->present = present;
    if (!present) {
        /* Header absent: identity is what non-negotiating clients expect. */
        out->identity_q = 1000;
        out->gzip_q = out->br_q = out->zstd_q = out->dcb_q = out->dcz_q = 0;
        return;
    }

    while (pos < value.n) {
        size_t end = pos, item_start, item_end, tstart, tend;
        while (end < value.n && value.p[end] != ',') end++;
        item_start = pos;
        item_end = end;
        pos = end + 1;
        while (item_start < item_end && (value.p[item_start] == ' ' || value.p[item_start] == '\t')) item_start++;
        while (item_end > item_start && (value.p[item_end - 1] == ' ' || value.p[item_end - 1] == '\t')) item_end--;
        if (item_start == item_end) continue;

        tstart = item_start;
        tend = tstart;
        while (tend < item_end && value.p[tend] != ';' &&
               value.p[tend] != ' ' && value.p[tend] != '\t') tend++;
        if (tend == tstart) continue;
        any_token = 1;

        /* Parse parameters after token for q=... */
        {
            int q = 0; /* default when explicit item present but q unparsed */
            size_t p = tend;
            int q_seen = 0;
            while (p < item_end) {
                size_t ps, pe;
                while (p < item_end && (value.p[p] == ' ' || value.p[p] == '\t' || value.p[p] == ';')) p++;
                ps = p;
                while (p < item_end && value.p[p] != ';') p++;
                pe = p;
                while (pe > ps && (value.p[pe - 1] == ' ' || value.p[pe - 1] == '\t')) pe--;
                /* look for q= (case-insensitive) */
                {
                    size_t k = ps;
                    while (k < pe && (value.p[k] == ' ' || value.p[k] == '\t')) k++;
                    if (k + 2 <= pe && (value.p[k] == 'q' || value.p[k] == 'Q') && value.p[k + 1] == '=') {
                        int pq = ae_qvalue(value.p + k + 2, pe - (k + 2));
                        q = pq < 0 ? 0 : pq;
                        q_seen = 1;
                    }
                }
            }
            if (!q_seen) q = 1000;
            if (ae_tok_eq(value.p + tstart, tend - tstart, "identity")) {
                if (identity < 0) identity = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "gzip") ||
                       ae_tok_eq(value.p + tstart, tend - tstart, "x-gzip")) {
                if (gzip < 0) gzip = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "br")) {
                if (br < 0) br = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "zstd")) {
                if (zstd < 0) zstd = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "dcb")) {
                if (dcb < 0) dcb = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "dcz")) {
                if (dcz < 0) dcz = q;
            } else if (ae_tok_eq(value.p + tstart, tend - tstart, "*")) {
                if (star < 0) star = q;
            }
        }
    }

    out->identity_q = (identity >= 0) ? identity : ((star == 0) ? 0 : 1000);
    out->gzip_q  = (gzip  >= 0) ? gzip  : (star >= 0 ? star : 0);
    out->br_q    = (br    >= 0) ? br    : (star >= 0 ? star : 0);
    out->zstd_q  = (zstd  >= 0) ? zstd  : (star >= 0 ? star : 0);
    out->dcb_q   = (dcb   >= 0) ? dcb   : (star >= 0 ? star : 0);
    out->dcz_q   = (dcz   >= 0) ? dcz   : (star >= 0 ? star : 0);
    if (!any_token) {
        /* Present but empty value: only identity is acceptable. */
        out->identity_q = 1000;
        out->gzip_q = out->br_q = out->zstd_q = out->dcb_q = out->dcz_q = 0;
    }
}

static int ae_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int http_decode_available_dictionary(Slice value, uint8_t out_hash[32]) {
    size_t s = 0, e = value.n, i, o = 0;
    if (!value.p || !out_hash) return -1;
    while (s < e && (value.p[s] == ' ' || value.p[s] == '\t')) s++;
    while (e > s && (value.p[e - 1] == ' ' || value.p[e - 1] == '\t')) e--;
    if (e - s < 6 || value.p[s] != ':' || value.p[e - 1] != ':') return -1;
    s++;
    e--;
    i = s;
    while (i < e) {
        size_t rem = e - i;
        int v0, v1;
        if (rem < 2) return -1;
        v0 = ae_b64_val((unsigned char)value.p[i]);
        v1 = ae_b64_val((unsigned char)value.p[i + 1]);
        if (v0 < 0 || v1 < 0) return -1;
        if (rem == 2) {
            if ((v1 & 0x0f) || o + 1 > 32) return -1;
            out_hash[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            i += 2;
            break;
        }
        if (value.p[i + 2] == '=') {
            if (rem != 4 || value.p[i + 3] != '=' || (v1 & 0x0f) || o + 1 > 32)
                return -1;
            out_hash[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
            i += 4;
            break;
        }
        if (rem == 3) return -1;
        {
            int v2 = ae_b64_val((unsigned char)value.p[i + 2]);
            if (v2 < 0) return -1;
            if (value.p[i + 3] == '=') {
                if (rem != 4 || (v2 & 0x03) || o + 2 > 32) return -1;
                out_hash[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
                out_hash[o++] = (uint8_t)((v1 << 4) | (v2 >> 2));
                i += 4;
                break;
            }
            {
                int v3 = ae_b64_val((unsigned char)value.p[i + 3]);
                if (v3 < 0 || o + 3 > 32) return -1;
                out_hash[o++] = (uint8_t)((v0 << 2) | (v1 >> 4));
                out_hash[o++] = (uint8_t)((v1 << 4) | (v2 >> 2));
                out_hash[o++] = (uint8_t)((v2 << 6) | v3);
                i += 4;
            }
        }
    }
    return (o == 32 && i == e) ? 0 : -1;
}

int http_parse_sf_string(Slice value, char *out, size_t cap, size_t *out_len) {
    size_t s = 0, e = value.n, i, o = 0;
    if (!value.p || !out || cap == 0) return -1;
    while (s < e && (value.p[s] == ' ' || value.p[s] == '\t')) s++;
    while (e > s && (value.p[e - 1] == ' ' || value.p[e - 1] == '\t')) e--;
    if (e - s < 2 || value.p[s] != '"') return -1;
    for (i = s + 1; i < e; i++) {
        unsigned char c = (unsigned char)value.p[i];
        if (c == '"') {
            if (i != e - 1) return -1; /* trailing garbage after closing DQUOTE */
            out[o] = 0;
            if (out_len) *out_len = o;
            return 0;
        }
        if (c == '\\') {
            if (i + 1 >= e) return -1;
            c = (unsigned char)value.p[i + 1];
            if (c != '"' && c != '\\') return -1; /* RFC 8941 only \" and \\ */
            i++;
        } else if (c < 0x20 || c > 0x7e) {
            return -1;
        }
        if (o + 1 >= cap) return -1;
        out[o++] = (char)c;
    }
    return -1; /* no closing DQUOTE */
}

const char *http_mime(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    dot++;
    if (!strcasecmp(dot, "html") || !strcasecmp(dot, "htm")) return "text/html; charset=utf-8";
    if (!strcasecmp(dot, "css")) return "text/css; charset=utf-8";
    if (!strcasecmp(dot, "js") || !strcasecmp(dot, "mjs")) return "text/javascript; charset=utf-8";
    if (!strcasecmp(dot, "json")) return "application/json; charset=utf-8";
    if (!strcasecmp(dot, "txt")) return "text/plain; charset=utf-8";
    if (!strcasecmp(dot, "svg")) return "image/svg+xml";
    if (!strcasecmp(dot, "png")) return "image/png";
    if (!strcasecmp(dot, "jpg") || !strcasecmp(dot, "jpeg")) return "image/jpeg";
    if (!strcasecmp(dot, "gif")) return "image/gif";
    if (!strcasecmp(dot, "webp")) return "image/webp";
    if (!strcasecmp(dot, "ico")) return "image/x-icon";
    if (!strcasecmp(dot, "woff")) return "font/woff";
    if (!strcasecmp(dot, "woff2")) return "font/woff2";
    if (!strcasecmp(dot, "wasm")) return "application/wasm";
    if (!strcasecmp(dot, "webmanifest")) return "application/manifest+json";
    if (!strcasecmp(dot, "pdf")) return "application/pdf";
    if (!strcasecmp(dot, "xml")) return "application/xml";
    return "application/octet-stream";
}

void http_format_date(uint64_t epoch, char output[30]) {
    static const char *days[] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static const char *months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    time_t value = (time_t)epoch;
    struct tm tm;
#ifdef _WIN32
    if (gmtime_s(&tm, &value)) { output[0] = 0; return; }
#else
    if (!gmtime_r(&value, &tm)) { output[0] = 0; return; }
#endif
    {
        char formatted[64];
        int n = snprintf(formatted, sizeof(formatted),
                         "%s, %02d %s %04d %02d:%02d:%02d GMT",
                         days[tm.tm_wday], tm.tm_mday, months[tm.tm_mon],
                         tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
        if (n < 0) n = 0;
        if (n > 29) n = 29;
        memcpy(output, formatted, (size_t)n);
        output[n] = 0;
    }
}

const char *http_date_now(void) {
    static time_t cached_t = (time_t)-1;
    static char cached[30];
    time_t now = time(NULL);
    if (now != cached_t || !cached[0]) {
        cached_t = now;
        http_format_date((uint64_t)now, cached);
    }
    return cached;
}

static int parse_month_name3(const char *m) {
    static const char *months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const char *p;
    if (!m || strlen(m) != 3) return -1;
    for (p = months; *p; p += 3)
        if (!memcmp(p, m, 3)) return (int)(p - months) / 3;
    return -1;
}

/* Parse HTTP-date (RFC 9110 §5.6.7): IMF-fixdate (preferred), plus obsolete
 * RFC 850 and ANSI C asctime formats for tolerance. Rejects trailing junk,
 * bad month names, and out-of-range calendar values (round-trip check). */
int http_parse_date(Slice value, uint64_t *epoch) {
    char text[64], wd[20], month[4];
    struct tm tm, chk;
    time_t result;
    int day = 0, year = 0, hour = 0, minute = 0, second = 0, mon = -1, n = 0;

    if (!epoch || !value.p || !value.n || value.n >= sizeof(text)) return -1;
    memcpy(text, value.p, value.n);
    text[value.n] = 0;
    memset(month, 0, sizeof(month));

    /* 1) IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT" */
    if (sscanf(text, "%7[^,], %d %3s %d %d:%d:%d GMT%n",
               wd, &day, month, &year, &hour, &minute, &second, &n) == 7 &&
        (size_t)n == value.n && strlen(wd) == 3) {
        mon = parse_month_name3(month);
    }
    /* 2) RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT" */
    if (mon < 0) {
        char m2[4] = {0};
        day = year = hour = minute = second = 0; n = 0;
        if (sscanf(text, "%15[^,], %d-%3[^-]-%d %d:%d:%d GMT%n",
                   wd, &day, m2, &year, &hour, &minute, &second, &n) == 7 &&
            (size_t)n == value.n) {
            mon = parse_month_name3(m2);
            if (mon >= 0 && year >= 0 && year < 100)
                year += (year < 70) ? 2000 : 1900;
        }
    }
    /* 3) ANSI C asctime: "Sun Nov  6 08:49:37 1994" */
    if (mon < 0) {
        char m3[4] = {0};
        day = year = hour = minute = second = 0; n = 0;
        if (sscanf(text, "%3s %3s %d %d:%d:%d %d%n",
                   wd, m3, &day, &hour, &minute, &second, &year, &n) == 7 &&
            (size_t)n == value.n) {
            mon = parse_month_name3(m3);
        }
    }
    if (mon < 0 || day < 1 || day > 31 || year < 1 || hour < 0 || hour > 23 ||
        minute < 0 || minute > 59 || second < 0 || second > 60)
        return -1;
    memset(&tm, 0, sizeof(tm));
    tm.tm_mday = day;
    tm.tm_mon = mon;
    tm.tm_year = year - 1900;
    tm.tm_hour = hour;
    tm.tm_min = minute;
    tm.tm_sec = second;
#ifdef _WIN32
    result = _mkgmtime(&tm);
#else
    result = timegm(&tm);
#endif
    if (result < 0) return -1;
#ifdef _WIN32
    if (gmtime_s(&chk, &result)) return -1;
#else
    if (!gmtime_r(&result, &chk)) return -1;
#endif
    if (chk.tm_year != year - 1900 || chk.tm_mon != mon || chk.tm_mday != day ||
        chk.tm_hour != hour || chk.tm_min != minute || chk.tm_sec != second)
        return -1;
    *epoch = (uint64_t)result;
    return 0;
}
