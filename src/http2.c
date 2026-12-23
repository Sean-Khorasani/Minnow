/* HTTP/2 (RFC 9113) skeleton: interface declared in http2.h.

   Full frame parsing, stream state, flow control, and the mapping onto
   the existing dispatch land with the h2 work in server.c. Until then
   this file compiles cleanly; http2_frame_parse reports "not an h2
   connection" so server.c can treat h2 traffic as HTTP/1 on this path.
*/
#include "http2.h"

#include <stdlib.h>
#include <string.h>

int http2_preface_partial(const char *data, size_t len) {
    size_t n = 0;
    while (data[n] && n < len) n++;
    if (len < H2_PREFACE_LEN) {
        if (memcmp(data, H2_PREFACE, len)) return -1;
        return 0;
    }
    if (len > H2_PREFACE_LEN) {
        if (memcmp(data, H2_PREFACE, H2_PREFACE_LEN)) return -1;
    }
    return 1;
}

H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list) {
    (void)max_streams; (void)max_header_list;
    return NULL;
}

void http2_conn_destroy(H2Conn *h2) {
    (void)h2;
}

int http2_frame_parse(H2Conn *h2, const char *data, size_t len,
                      size_t *consumed) {
    (void)h2; (void)data; (void)len; (void)consumed;
    return -1;
}

unsigned http2_last_error(const H2Conn *h2) {
    (void)h2;
    return 0;
}
