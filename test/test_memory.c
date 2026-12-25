/* Slab allocator, fixed-size pool and cache-line aligned allocation tests. */
#include "slab.h"
#include "pool.h"
#include "util.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

int main(void) {
    MfSlab s;
    MfPool p;
    int ok = 1, i;
    void *ptrs[24];
    void *first = NULL;
    memset(&s, 0, sizeof(s));
    if (mf_slab_init(&s, 24, 64, 4) != 0) ok = 0;
    for (i = 0; i < 24; i++) {
        ptrs[i] = mf_slab_alloc(&s);
        if (!ptrs[i] || ((uintptr_t)ptrs[i] & 63u) != 0) ok = 0;
        memset(ptrs[i], 0x5a, 24);
    }
    if (mf_slab_live(&s) != 24 || s.chunk_count != 6) ok = 0;
    for (i = 0; i < 24; i++) mf_slab_free(&s, ptrs[i]);
    if (mf_slab_live(&s) != 0) ok = 0;
    first = mf_slab_alloc(&s);
    if (!first || ((uintptr_t)first & 63u) != 0) ok = 0;
    mf_slab_free(&s, first);
    /* reuse + alignment after bulk free: no new chunks should be needed */
    {
        void *again[24];
        for (i = 0; i < 24; i++) {
            again[i] = mf_slab_alloc(&s);
            if (!again[i] || ((uintptr_t)again[i] & 63u) != 0) ok = 0;
        }
        if (s.chunk_count != 6) ok = 0;
        for (i = 0; i < 24; i++) mf_slab_free(&s, again[i]);
    }
    mf_slab_destroy(&s);
    if (s.chunks != NULL || s.alloc_count != 0) ok = 0;
    check(ok, "slab-alloc-align-reuse");

    ok = 1;
    if (mf_pool_init(&p, 48, 64, 3) != 0) ok = 0;
    {
        unsigned char *blk[12];
        void *seen = NULL;
        for (i = 0; i < 12; i++) {
            blk[i] = mf_pool_alloc(&p);
            if (!blk[i] || ((uintptr_t)blk[i] & 63u) != 0) ok = 0;
            for (int j = 0; j < 48; j++)
                if (blk[i][j] != 0) ok = 0;
            memset(blk[i], 0xa5, 48);
        }
        seen = blk[0];
        for (i = 0; i < 12; i++) mf_pool_free(&p, blk[i]);
        blk[0] = mf_pool_alloc(&p);
        if (!blk[0] || memcmp(blk[0], &(unsigned char[48]){0}, 48) != 0)
            ok = 0;
        /* freed blocks are recycled, not newly malloc'ed */
        if (p.slab.chunk_count != 4) ok = 0;
        (void)seen;
        mf_pool_free(&p, blk[0]);
    }
    mf_pool_destroy(&p);
    check(ok, "pool-zeroed-reuse");

    ok = 1;
    {
        unsigned char *a = mf_aligned_calloc(64, 100);
        if (!a || ((uintptr_t)a & 63u) != 0) ok = 0;
        else {
            for (int j = 0; j < 100; j++) if (a[j] != 0) ok = 0;
        }
        free(a);
        if (mf_aligned_calloc(63, 8) != NULL) ok = 0;
    }
    check(ok, "aligned-calloc");
    return failures ? 1 : 0;
}
