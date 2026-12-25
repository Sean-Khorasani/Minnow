#ifndef MF_HPACK_H
#define MF_HPACK_H

#include "util.h"

#include <stddef.h>
#include <stdint.h>

/* Decoded HTTP/2 header field. name and value are separately heap-allocated
 * and NUL-terminated, with explicit byte lengths (values may legally contain
 * octets outside printable ASCII). Free with hpack_headers_free(). */
typedef struct {
    char *name;
    size_t name_len;
    char *value;
    size_t value_len;
} HHeader;

/* Dynamic table entry (RFC 7541 §4.1: entry size = |name| + |value| + 32). */
typedef struct {
    char *name;
    size_t name_len;
    char *value;
    size_t value_len;
    size_t size;
} HDynamicEntry;

/* Per-direction HPACK context.
 *
 * Decoder side (hpack_decode):
 *   max_allowed_size = peer's allowed SETTINGS_HEADER_TABLE_SIZE.
 *   max_size         = current dynamic table capacity (changed by Dynamic
 *                      Table Size Update instructions).
 * Encoder side (hpack_encode):
 *   max_allowed_size = peer's SETTINGS_HEADER_TABLE_SIZE (our sending limit).
 *   max_size         = capacity used when emitting/inserting entries.
 */
typedef struct {
    HDynamicEntry *dynamic;   /* newest-first: dynamic[0] has HPACK index 62 */
    size_t dynamic_count;
    size_t dynamic_cap;
    size_t size;              /* sum of entry sizes currently stored */
    size_t max_size;          /* current table size limit */
    size_t max_allowed_size;  /* maximum permitted table size */
} Hpack;

/* Borrowed field for HPACK encoding. */
typedef struct {
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
    int no_index;             /* sensitive: never index value, never add to table */
} HpackField;

void hpack_init(Hpack *h, size_t max_table_size);
void hpack_destroy(Hpack *h);

/* Update SETTINGS_HEADER_TABLE_SIZE limit (evicts as required). */
void hpack_set_max_table_size(Hpack *h, size_t max_allowed_size);

size_t hpack_table_size(const Hpack *h);
size_t hpack_table_count(const Hpack *h);
size_t hpack_table_max_size(const Hpack *h);

/* Integer primitives (RFC 7541 §5.1). */
int hpack_encode_int(uint8_t *out, size_t cap, uint8_t high_bits,
                     unsigned prefix_bits, size_t value);
int hpack_decode_int(const uint8_t *data, size_t len, size_t *pos,
                     unsigned prefix_bits, size_t *value);

/* String literal primitives (RFC 7541 §5.2, with Huffman coding). */
int hpack_encode_str(Buffer *out, const char *s, size_t n, int use_huffman);
int hpack_decode_str(const uint8_t *data, size_t len, size_t *pos,
                     char **out, size_t *out_len, size_t max_bytes);

/* Generalized N-bit-prefix string literal (RFC 9204 §4.1.2, N in 2..8):
 * the first (8-N) bits of the first octet hold `high_bits`, the H flag is
 * bit (N-1), and the encoded length uses an (N-1)-bit prefix integer.
 * With N=8 and high_bits=0 these are identical to the two helpers above. */
int hpack_encode_str_nbits(Buffer *out, uint8_t high_bits, unsigned nbits,
                           const char *s, size_t n, int use_huffman);
int hpack_decode_str_nbits(const uint8_t *data, size_t len, size_t *pos,
                           unsigned nbits, char **out, size_t *out_len,
                           size_t max_bytes);

/* Emit a Dynamic Table Size Update (RFC 7541 §4.2). */
int hpack_encode_table_size(Buffer *out, size_t new_size);

/* Encode a header list into a complete HPACK header block.
 * Encoder uses static/dynamic table lookup, incremental indexing for
 * indexable fields, never-indexed literals for no_index fields, and Huffman
 * string coding when use_huffman != 0. Returns 0 on success, -1 on OOM. */
int hpack_encode(Buffer *out, Hpack *h, const HpackField *fields,
                 size_t count, int use_huffman);

/* Decode a complete HPACK header block (RFC 7541 §6).
 * On success returns 0, sets *outcount and fills out[0..*outcount) with
 * heap-allocated strings; caller owns them via hpack_headers_free().
 * Returns -1 on compression error (bad index, bad Huffman padding, invalid
 * table size update, list size > max_list_size or outcap, OOM); in that
 * case *outcount is 0 and all partial allocations have been freed. */
int hpack_decode(Hpack *h, const uint8_t *data, size_t len,
                 HHeader *out, size_t outcap, size_t *outcount,
                 size_t max_list_size);

void hpack_headers_free(HHeader *hdrs, size_t count);

/* RFC 9113 §8.3.1 / §8.2 request field validation.
 * extended_connect != 0 permits :protocol on CONNECT requests (RFC 8441).
 * Rejects uppercase names, duplicate/pseudo-order violations, connection-
 * specific headers, non-"trailers" TE, CR/LF/NUL in values, etc. */
int hpack_validate_request(const HHeader *hdrs, size_t count,
                           int extended_connect);

#endif /* MF_HPACK_H */
