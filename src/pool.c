#include "pool.h"

#include <string.h>

int mf_pool_init(MfPool *p, size_t block_size, size_t align,
                 size_t blocks_per_chunk) {
    if (!p || block_size == 0) return -1;
    memset(p, 0, sizeof(*p));
    p->block_size = block_size;
    if (mf_slab_init(&p->slab, block_size, align, blocks_per_chunk) != 0)
        return -1;
    return 0;
}

void *mf_pool_alloc(MfPool *p) {
    void *b;
    if (!p || !p->block_size) return NULL;
    b = mf_slab_alloc(&p->slab);
    if (b) memset(b, 0, p->block_size);
    return b;
}

void mf_pool_free(MfPool *p, void *block) {
    if (!p || !p->block_size) return;
    mf_slab_free(&p->slab, block);
}

void mf_pool_destroy(MfPool *p) {
    if (!p) return;
    mf_slab_destroy(&p->slab);
    p->block_size = 0;
}
