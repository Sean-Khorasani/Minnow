#ifndef MF_CACHE_H
#define MF_CACHE_H

#include "common.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>

typedef intptr_t MfFile;
#define MF_FILE_INVALID ((MfFile)-1)

typedef struct {
    uint64_t size, mtime_sec, mtime_nsec, device, inode;
} MfStat;

MfFile mf_open_read(const char *path);
void mf_close_file(MfFile file);
int mf_stat_file(MfFile file, MfStat *stat);
int mf_stat_path(const char *path, MfStat *stat);
int mf_read_file(MfFile file, void *data, size_t len);

typedef struct CacheEntry {
    MfFile file;
    MfStat stat;
    char *path;
    unsigned char *data;
    char *header;
    size_t header_len;
    char etag[48];
    unsigned char *gz_data;   /* cached gzip body (or NULL for negative cache) */
    size_t gz_len;
    unsigned gz_level;
    int gz_valid;             /* gz result computed for current stat+level */
    unsigned refs;
    int orphan;
    uint64_t checked_at;
    struct CacheEntry *prev, *next;
    struct CacheEntry *hnext; /* chained hash bucket */
} CacheEntry;

typedef struct {
    CacheEntry *entries;
    unsigned capacity, used;
    size_t bytes, max_bytes, max_file;
    unsigned revalidate;
    CacheEntry *head, *tail;
    CacheEntry **buckets;
    unsigned bucket_mask;
    unsigned *free_stack;
    unsigned free_count;
    uint64_t now;
    unsigned cache_max_age;
} Cache;

int cache_init(Cache *cache, const Site *site);
void cache_destroy(Cache *cache);
/* Preload regular files under site->root (bounded by cache entries/bytes and
 * a traversal limit; no symlinks) so forked workers can share the cached
 * pages copy-on-write. Returns number of entries loaded. */
size_t cache_preload(Cache *cache, const Site *site);
/* 0 = file, 404 = absent, 403 = non-regular, 500 = other failure. */
int cache_lookup(Cache *cache, const char *path, uint64_t now, CacheEntry **entry);
/* Like cache_lookup but force_revalidate != 0 forces entry_refresh() even
 * when site cache_revalidate == 0 (used for request Cache-Control: no-cache). */
int cache_lookup_ex(Cache *cache, const char *path, uint64_t now,
                    int force_revalidate, CacheEntry **entry);
/* Hinted lookup: if hint is a live entry in this cache for the same path and
 * revalidation is not due, refresh LRU/checked_at without hashing the path. */
CacheEntry *cache_lookup_hint(Cache *cache, const char *path, uint64_t now,
                              int force_revalidate, CacheEntry *hint,
                              int *rc);
void cache_release(Cache *cache, CacheEntry *entry);
/* Returns 0 when a smaller gzip representation is available in *out_data, *out_len,
 * 1 when identity is preferred (compression disabled for entry or result not
 * smaller), -1 on size limit or failure. Result is cached on entry and
 * invalidated automatically by entry_refresh(). */
int cache_gzip_variant(Cache *cache, CacheEntry *entry, const Site *site,
                       const unsigned char **data, size_t *len);

#endif
