/* HPACK skeleton (RFC 7541): interface defined in hpack.h.
 *
 * Static table (Table 1, Appendix A) + optional dynamic table.
 * Encoding: each field encoded via its index into the static table.
 * Decoding: supports both static-only and dynamic tables.
 */

#include "hpack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *STATIC_TABLE[] = {
    "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    ":authority", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    ":method", "GET", "POST", "", "", "", "", "", "", "", "", "", "", "",
    ":path", "/", "/index.html", "", "", "", "", "", "", "", "", "", "", "",
    ":scheme", "http", "https", "", "", "", "", "", "", "", "", "", "", "",
    ":status", "200", "204", "206", "304", "400", "404", "500", "", "", "", "",
    "accept-charset", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "accept-encoding", "gzip, deflate", "", "", "", "", "", "", "", "", "", "",
    "accept-language", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "accept-ranges", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "accept", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "access-control-allow-origin", "", "", "", "", "", "", "", "", "", "", "",
    "age", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "allow", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "authorization", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "cache-control", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-disposition", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-encoding", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-language", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-length", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-location", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-range", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "content-type", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "cookie", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "date", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "etag", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "expect", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "expires", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "from", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "host", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "if-match", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "if-modified-since", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "if-none-match", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "if-range", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "if-unmodified-since", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "last-modified", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "link", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "location", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "max-forwards", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "proxy-authenticate", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "proxy-authorization", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "range", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "referer", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "refresh", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "retry-after", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "server", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "set-cookie", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "strict-transport-security", "", "", "", "", "", "", "", "", "", "", "", "",
    "transfer-encoding", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "user-agent", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "vary", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "via", "", "", "", "", "", "", "", "", "", "", "", "", "",
    "www-authenticate", "", "", "", "", "", "", "", "", "", "", "", "", ""
};

void hpack_init(HpackTable *t, size_t max_size) {
    memset(t, 0, sizeof(*t));
    t->max_size = max_size;
}

int hpack_encode(const char *text, HpackTable *table, void *out, size_t outlen) {
    (void)text; (void)table; (void)out; (void)outlen;
    return -1;
}

int hpack_decode(const char *data, HpackTable *table, void *out, size_t outlen) {
    (void)data; (void)table; (void)out; (void)outlen;
    return -1;
}
