#ifndef MF_DEFLATE_H
#define MF_DEFLATE_H

#include "util.h"

#include <stddef.h>
#include <stdint.h>

uint32_t mf_crc32(const void *data, size_t len);
uint32_t mf_adler32(const void *data, size_t len);

/* Raw DEFLATE stream (RFC 1951): adaptive stored or fixed-Huffman blocks with
 * 32 KiB-window LZ77 hash-chain matching (level 1..9 effort, 0 = default 6).
 * Appends to out; returns 0 on success or -1 on allocation failure/oversize. */
int mf_deflate_raw(const void *data, size_t len, Buffer *out, int level);

/* zlib stream (RFC 1950): 2-byte header (FCHECK % 31 == 0) + DEFLATE + Adler-32 BE. */
int mf_zlib_compress(const void *data, size_t len, Buffer *out, int level);

/* gzip stream (RFC 1952): 10-byte header + DEFLATE + CRC32 LE + ISIZE LE. */
int mf_gzip_compress(const void *data, size_t len, Buffer *out, int level);

#endif /* MF_DEFLATE_H */
