#ifndef MF_SHA256_H
#define MF_SHA256_H

#include <stddef.h>
#include <stdint.h>

/* SHA-256 (FIPS 180-4) and HMAC-SHA256 (RFC 2104) for API gateway request
 * signing. Plain C, no TLS backend dependency. */
typedef struct {
    uint32_t h[8];
    uint64_t total;
    unsigned char block[64];
    size_t used;
} Sha256;

void sha256_init(Sha256 *ctx);
void sha256_update(Sha256 *ctx, const void *data, size_t len);
void sha256_final(Sha256 *ctx, unsigned char out[32]);
void sha256_buf(const void *data, size_t len, unsigned char out[32]);

/* RFC 2104 HMAC-SHA256; out is 32 bytes. */
void hmac_sha256(const void *key, size_t key_len,
                 const void *data, size_t data_len,
                 unsigned char out[32]);

/* Lower-case hex helpers. hex output is 2*len+1 bytes (NUL terminated);
 * hex decoding returns 0 on success, -1 on malformed input. */
void sha256_hex(const unsigned char *data, size_t len, char *out);
int sha256_hex_decode(const char *hex, size_t hex_len, unsigned char *out,
                      size_t out_cap, size_t *out_len);

#endif /* MF_SHA256_H */
