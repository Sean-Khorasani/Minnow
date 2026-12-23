/* HPACK skeleton (RFC 7541): interface defined in hpack.h.

   This file compiles cleanly and links into every backend. A full static
   Huffman table (RFC 7541 Appendix B) and dynamic-table eviction are the
   next steps once h2 frame parsing is wired into server.c.
*/
#include "hpack.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
