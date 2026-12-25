#ifndef MF_SLAB_H
#define MF_SLAB_H

#include <stddef.h>

/* Fixed-size, cache-line-aligned slab allocator for long-lived connection
 * structures and other fixed-size objects. Single-threaded per worker. */
typedef struct MfSlabChunk MfSlabChunk;

typedef struct {
    size_t obj_size;
    size_t obj_stride;
    size_t objs_per_chunk;
    size_t align;
    void *free_list;
    MfSlabChunk *chunks;
    size_t chunk_count;
    size_t alloc_count;   /* live allocations */
} MfSlab;

/* obj_size > 0, align must be a power of two >= sizeof(void*);
 * objs_per_chunk == 0 selects 16. Returns 0 or -1. */
int mf_slab_init(MfSlab *s, size_t obj_size, size_t align,
                 size_t objs_per_chunk);
void *mf_slab_alloc(MfSlab *s);
void mf_slab_free(MfSlab *s, void *p);
void mf_slab_destroy(MfSlab *s);
size_t mf_slab_live(const MfSlab *s);

#endif /* MF_SLAB_H */
