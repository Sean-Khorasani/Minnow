#include "slab.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct MfSlabChunk {
    void *mem;
    MfSlabChunk *next;
};

int mf_slab_init(MfSlab *s, size_t obj_size, size_t align,
                 size_t objs_per_chunk) {
    size_t stride;
    if (!s || obj_size == 0 || align < sizeof(void *) ||
        (align & (align - 1)) != 0)
        return -1;
    memset(s, 0, sizeof(*s));
    stride = (obj_size + align - 1) & ~(align - 1);
    if (stride < obj_size) return -1;
    s->obj_size = obj_size;
    s->obj_stride = stride;
    s->align = align;
    s->objs_per_chunk = objs_per_chunk ? objs_per_chunk : 16;
    return 0;
}

void *mf_slab_alloc(MfSlab *s) {
    void *p;
    if (!s) return NULL;
    if (!s->free_list) {
        MfSlabChunk *ch = malloc(sizeof(*ch));
        size_t bytes, i;
        void *mem = NULL;
        if (!ch) return NULL;
        if (s->objs_per_chunk > SIZE_MAX / s->obj_stride) {
            free(ch);
            return NULL;
        }
        bytes = s->objs_per_chunk * s->obj_stride;
        if (posix_memalign(&mem, s->align, bytes) != 0 || !mem) {
            free(ch);
            return NULL;
        }
        ch->mem = mem;
        ch->next = s->chunks;
        s->chunks = ch;
        s->chunk_count++;
        /* Push all slots except the first onto the free list. */
        for (i = 1; i < s->objs_per_chunk; i++) {
            void *slot = (char *)mem + i * s->obj_stride;
            *(void **)slot = s->free_list;
            s->free_list = slot;
        }
        s->alloc_count++;
        return mem;
    }
    p = s->free_list;
    s->free_list = *(void **)p;
    s->alloc_count++;
    return p;
}

void mf_slab_free(MfSlab *s, void *p) {
    if (!s || !p) return;
    *(void **)p = s->free_list;
    s->free_list = p;
    if (s->alloc_count) s->alloc_count--;
}

void mf_slab_destroy(MfSlab *s) {
    MfSlabChunk *ch;
    if (!s) return;
    ch = s->chunks;
    while (ch) {
        MfSlabChunk *next = ch->next;
        free(ch->mem);
        free(ch);
        ch = next;
    }
    memset(s, 0, sizeof(*s));
}

size_t mf_slab_live(const MfSlab *s) {
    return s ? s->alloc_count : 0;
}
