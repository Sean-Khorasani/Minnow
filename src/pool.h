#ifndef MF_POOL_H
#define MF_POOL_H

#include "slab.h"

#include <stddef.h>

/* Fixed-size, zero-on-alloc memory pool for frequent transient allocations
 * (QUIC sent-packet records, tx frame items, ...). Backed by MfSlab. */
typedef struct {
    MfSlab slab;
    size_t block_size;
} MfPool;

int mf_pool_init(MfPool *p, size_t block_size, size_t align,
                 size_t blocks_per_chunk);
void *mf_pool_alloc(MfPool *p);   /* zeroed block */
void mf_pool_free(MfPool *p, void *block);
void mf_pool_destroy(MfPool *p);

#endif /* MF_POOL_H */
