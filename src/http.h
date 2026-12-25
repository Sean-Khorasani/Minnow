#ifndef MF_HTTP_H
#define MF_HTTP_H

#include "util.h"

#include <stddef.h>
#include <stdint.h>

typedef struct { const char *p; size_t n; } Slice;

typedef struct {
    Slice method, target, host, if_none_match, content_type;
    Slice if_match, if_modified_since, if_unmodified_since;
    Slice if_range, range;
    Slice accept_encoding;          /* first Accept-Encoding field value */
    int has_accept_encoding;        /* Accept-Encoding header present */
    Slice available_dictionary;     /* RFC 9842 Available-Dictionary */
    Slice dictionary_id;            /* RFC 9842 Dictionary-ID */
    Slice referer, user_agent;
    Slice x_request_id;             /* first X-Request-Id header */
    /* Raw HTTP/1 trailer field lines ("name: value\r\n...") forwarded by
     * proxy routes when non-empty (e.g. trailers received over HTTP/2). */
    Slice trailers;
    const char *body;
    size_t body_len;
    size_t header_len;
    size_t wire_len;        /* wire octets consumed (incl. chunk framing) */
    int minor;
    int chunked;            /* Transfer-Encoding: chunked (decoded in place) */
    int expect_continue;    /* Expect: 100-continue requested */
    int cache_no_cache;     /* Cache-Control no-cache/max-age=0/no-store or Pragma */
    int keep_alive;
    int priority_urgency;  /* 0-7 (default 7) */
    int priority_incremental;  /* non-negative */
} HttpRequest;

typedef struct { const char *p, *end; } HttpHeaderIter;

/* Returns bytes through the first CRLFCRLF, or -1 if not present. */
ptrdiff_t mf_header_end(const char *data, size_t len);
ptrdiff_t mf_header_end_c(const char *data, size_t len);

/* 0 = complete, 1 = more input required, otherwise an HTTP error status. */
int http_parse(HttpRequest *request, const char *data, size_t len,
               size_t max_header, size_t max_body);
void http_header_iter_init(const HttpRequest *request, const char *data,
                           HttpHeaderIter *iter);
int http_header_next(HttpHeaderIter *iter, Slice *name, Slice *value);
int slice_ieq(Slice slice, const char *text);
int http_header_hop(Slice name);
/* True when a Cache-Control field triggers origin revalidation
 * (no-cache, no-store, or max-age=0, quote-aware). */
int http_cache_control_no_cache(Slice value);

/* RFC 9110 §12.5.3 Accept-Encoding weights (q * 1000, 0..1000; -1 = unset). */
typedef struct {
    int present;
    int identity_q;
    int gzip_q;
    int br_q;
    int zstd_q;
    int dcb_q;
    int dcz_q;
} AcceptEncoding;
void http_accept_encoding_parse(Slice value, int present, AcceptEncoding *out);
/* RFC 9842 §2.2 Available-Dictionary: Structured Field Byte Sequence holding
 * exactly the 32-byte SHA-256 of the raw dictionary. Returns 0 or -1. */
int http_decode_available_dictionary(Slice value, uint8_t out_hash[32]);
/* RFC 8941 §3.3.3 Structured Field String (Dictionary-ID). Writes decoded
 * NUL-terminated string of length *out_len (must be < cap). Returns 0 or -1. */
int http_parse_sf_string(Slice value, char *out, size_t cap, size_t *out_len);
int http_decode_path(Slice target, char *output, size_t cap, Slice *query);
const char *http_mime(const char *path);
void http_format_date(uint64_t epoch, char output[30]);
/* Current-date IMF-fixdate string cached per second (worker data thread). */
const char *http_date_now(void);
int http_parse_date(Slice value, uint64_t *epoch);

#endif
