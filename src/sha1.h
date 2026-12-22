#ifndef MF_SHA1_H
#define MF_SHA1_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[5];
    uint64_t total;
    unsigned char block[64];
    size_t used;
} Sha1;

void sha1_init(Sha1 *ctx);
void sha1_update(Sha1 *ctx, const void *data, size_t len);
void sha1_final(Sha1 *ctx, unsigned char out[20]);

#endif
