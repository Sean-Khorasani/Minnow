/* Bounded LRU response cache with FNV-1a chained hash index.
 *
 * Each cached entry owns an open fd and a precomputed 200 response header
 * block (status, Content-Type/Length, ETag, Last-Modified, Cache-Control),
 * so serving is a header memcpy plus sendfile/read. Files larger than
 * cfg->cache_file_max stream through an orphan entry: never cached, freed
 * when the last reference is released.
 */
#include "cache.h"
#include "deflate.h"
#include "http.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ---------- low-level file helpers ---------- */

MfFile mf_open_read(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    return fd < 0 ? MF_FILE_INVALID : (MfFile)fd;
}

void mf_close_file(MfFile file) {
    if (file != MF_FILE_INVALID) close((int)file);
}

static void stat_to_mfstat(const struct stat *st, MfStat *out) {
    out->size = (uint64_t)st->st_size;
#ifdef __APPLE__
    out->mtime_sec = (uint64_t)st->st_mtimespec.tv_sec;
    out->mtime_nsec = (uint64_t)st->st_mtimespec.tv_nsec;
#else
    out->mtime_sec = (uint64_t)st->st_mtim.tv_sec;
    out->mtime_nsec = (uint64_t)st->st_mtim.tv_nsec;
#endif
    out->device = (uint64_t)st->st_dev;
    out->inode = (uint64_t)st->st_ino;
}

int mf_stat_file(MfFile file, MfStat *out) {
    struct stat st;
    if (file == MF_FILE_INVALID || fstat((int)file, &st)) return -1;
    stat_to_mfstat(&st, out);
    return 0;
}

int mf_stat_path(const char *path, MfStat *out) {
    struct stat st;
    if (stat(path, &st)) return -1;
    stat_to_mfstat(&st, out);
    return 0;
}

int mf_read_file(MfFile file, void *data, size_t len) {
    char *out = data;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read((int)file, out + done, len - done);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* ---------- hashing ---------- */

static uint64_t fnv1a(const void *data, size_t len) {
    const unsigned char *p = data;
    uint64_t hash = 14695981039346656037ULL;
    while (len--) {
        hash ^= *p++;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static unsigned bucket_of(const Cache *cache, const char *path) {
    return (unsigned)(fnv1a(path, strlen(path)) & cache->bucket_mask);
}

/* ---------- entry lifecycle ---------- */

static CacheEntry *entry_alloc(Cache *cache) {
    CacheEntry *entry;
    if (!cache->free_count) return NULL;
    entry = &cache->entries[cache->free_stack[--cache->free_count]];
    memset(entry, 0, sizeof(*entry));
    entry->file = MF_FILE_INVALID;
    return entry;
}

static void entry_push_free(Cache *cache, CacheEntry *entry) {
    cache->free_stack[cache->free_count++] = (unsigned)(entry - cache->entries);
}

static size_t entry_mem_bytes(const CacheEntry *entry) {
    return (entry->data ? entry->stat.size : 0) + (entry->gz_data ? entry->gz_len : 0);
}

/* Release owned resources without touching pool/byte counters. */
static void entry_free_fields(CacheEntry *entry) {
    mf_close_file(entry->file);
    entry->file = MF_FILE_INVALID;
    free(entry->path);
    free(entry->data);
    free(entry->gz_data);
    free(entry->header);
    entry->path = NULL;
    entry->data = NULL;
    entry->gz_data = NULL;
    entry->gz_len = 0;
    entry->header = NULL;
    entry->header_len = 0;
}

static void entry_destroy(Cache *cache, CacheEntry *entry) {
    entry_free_fields(entry);
    entry_push_free(cache, entry);
}

static void unlink_hash(Cache *cache, CacheEntry *entry) {
    unsigned bucket = bucket_of(cache, entry->path);
    CacheEntry **link = &cache->buckets[bucket];
    while (*link && *link != entry) link = &(*link)->hnext;
    if (*link) *link = entry->hnext;
    entry->hnext = NULL;
}

static void lru_unlink(Cache *cache, CacheEntry *entry) {
    if (entry->prev) entry->prev->next = entry->next;
    else cache->head = entry->next;
    if (entry->next) entry->next->prev = entry->prev;
    else cache->tail = entry->prev;
    entry->prev = entry->next = NULL;
}

static void lru_push_head(Cache *cache, CacheEntry *entry) {
    entry->prev = NULL;
    entry->next = cache->head;
    if (cache->head) cache->head->prev = entry;
    cache->head = entry;
    if (!cache->tail) cache->tail = entry;
}

/* Detach a cached entry that must not be served any more (file changed or
 * vanished while it was in flight). Entries with live references survive
 * until cache_release; unreferenced ones are freed immediately. */
static void entry_retire(Cache *cache, CacheEntry *entry) {
    if (!entry->orphan) {
        entry->orphan = 1;
        cache->used--;
        cache->bytes -= entry_mem_bytes(entry);
        unlink_hash(cache, entry);
        lru_unlink(cache, entry);
    }
    if (!entry->refs) {
        entry_free_fields(entry);
        entry_push_free(cache, entry);
    }
}

static void evict_lru(Cache *cache, size_t need) {
    CacheEntry *entry = cache->tail;
    while ((cache->used > cache->capacity ||
            cache->bytes + need > cache->max_bytes) && entry) {
        CacheEntry *next = entry->prev;
        if (!entry->refs) {
            cache->bytes -= entry_mem_bytes(entry);
            cache->used--;
            entry_destroy(cache, entry);
        }
        entry = next;
    }
}

/* ---------- response header block ---------- */

static void build_etag(char out[48], const MfStat *st) {
    /* Hash fields explicitly: struct padding must never leak into ETags. */
    MfStat copy;
    uint64_t hash;
    memset(&copy, 0, sizeof(copy));
    copy.size = st->size;
    copy.mtime_sec = st->mtime_sec;
    copy.mtime_nsec = st->mtime_nsec;
    copy.device = st->device;
    copy.inode = st->inode;
    hash = fnv1a(&copy, sizeof(copy));
    snprintf(out, 48, "\"%016llx\"", (unsigned long long)hash);
}

static void build_header(Cache *cache, CacheEntry *entry) {
    Buffer buf = {0};
    char date[30];
    const char *mime = http_mime(entry->path);
    http_format_date(entry->stat.mtime_sec, date);
    buffer_puts(&buf, "HTTP/1.1 200 OK\r\n");
    buffer_printf(&buf, "Content-Type: %s\r\n", mime);
    buffer_printf(&buf, "Content-Length: %llu\r\n", (unsigned long long)entry->stat.size);
    buffer_printf(&buf, "ETag: %s\r\n", entry->etag);
    buffer_printf(&buf, "Last-Modified: %s\r\n", date);
    /* No trailing blank line and no Connection header here: those are
     * request-dependent and appended per request by serve_static(). Cache-Control
     * is also appended per response so a reloaded cache_max_age applies to
     * already-cached entries. */
    (void)cache;
    free(entry->header);
    entry->header = buf.data;
    entry->header_len = buf.len;
}

/* Re-stat the entry's *path*; returns 1 if the entry still describes the
 * file currently at that path, 0 if the path is gone or now names a
 * different file (caller must retire it and re-read). The old code fstat'ed
 * the cached fd: a replaced file keeps its old inode alive through the fd,
 * so replacement/deployment went unnoticed forever. */
static int entry_refresh(Cache *cache, CacheEntry *entry) {
    MfStat next;
    MfFile file;
    size_t old_data_bytes = entry->data ? (size_t)entry->stat.size : 0;
    if (mf_stat_path(entry->path, &next)) return 0; /* path gone */
    if (next.inode == entry->stat.inode &&
        next.size == entry->stat.size &&
        next.mtime_sec == entry->stat.mtime_sec &&
        next.mtime_nsec == entry->stat.mtime_nsec)
        return 1; /* unchanged */
    /* Path was replaced (new inode) or modified in place: re-read it. */
    if (entry->gz_data) {
        if (!entry->orphan) cache->bytes -= entry->gz_len;
        free(entry->gz_data);
    }
    entry->gz_data = NULL;
    entry->gz_len = 0;
    entry->gz_valid = 0;
    file = mf_open_read(entry->path);
    if (file == MF_FILE_INVALID) return 0;
    if (!entry->orphan) {
        if (old_data_bytes <= cache->bytes) cache->bytes -= old_data_bytes;
        else cache->bytes = 0;
    }
    mf_close_file(entry->file);
    entry->file = file;
    entry->stat = next;
    build_etag(entry->etag, &next);
    build_header(cache, entry);
    if (entry->data) {
        if (next.size > cache->max_file || next.size > SIZE_MAX - 1) {
            /* File grew beyond the in-memory cache limit: stream it instead. */
            free(entry->data);
            entry->data = NULL;
        } else {
            unsigned char *data = realloc(entry->data, next.size ? next.size : 1);
            size_t done = 0;
            int read_ok = 1;
            if (!data) return 1; /* keep old buffer; header already updated */
            entry->data = data;
            while (done < next.size) {
                ssize_t n = pread((int)entry->file, data + done,
                                  next.size - done, (off_t)done);
                if (n > 0) done += (size_t)n;
                else if (n < 0 && errno == EINTR) continue;
                else { read_ok = 0; break; }
            }
            if (!read_ok) {
                free(entry->data);
                entry->data = NULL;
            }
        }
    }
    if (!entry->orphan && entry->data) {
        cache->bytes += next.size;
        if (cache->max_bytes && cache->bytes > cache->max_bytes)
            evict_lru(cache, 0);
    }
    return 1;
}

/* ---------- public API ---------- */

int cache_init(Cache *cache, const Site *site) {
    unsigned capacity = site->cache_entries ? site->cache_entries : 1;
    unsigned bucket_count = 64;
    memset(cache, 0, sizeof(*cache));
    cache->capacity = capacity;
    cache->max_bytes = site->cache_bytes;
    cache->max_file = site->cache_file_max;
    cache->revalidate = site->cache_revalidate;
    cache->cache_max_age = site->cache_max_age;
    while (bucket_count < capacity * 2) bucket_count *= 2;
    cache->bucket_mask = bucket_count - 1;
    cache->entries = calloc(capacity, sizeof(CacheEntry));
    cache->buckets = calloc(bucket_count, sizeof(CacheEntry *));
    cache->free_stack = calloc(capacity, sizeof(unsigned));
    if (!cache->entries || !cache->buckets || !cache->free_stack) {
        cache_destroy(cache);
        return -1;
    }
    {
        unsigned i;
        for (i = 0; i < capacity; i++) cache->free_stack[i] = capacity - 1 - i;
        cache->free_count = capacity;
    }
    return 0;
}

static uint64_t cache_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

typedef struct {
    Cache *cache;
    const Site *site;
    size_t visited;
    size_t visit_limit;
    size_t loaded;
} CachePreload;

static void cache_preload_full(CachePreload *pl, const char *full,
                               uint64_t size) {
    CacheEntry *entry = NULL;
    Cache *cache = pl->cache;
    if (cache->used >= cache->capacity) return;
    if (size > cache->max_file) return;
    if (cache->max_bytes) {
        if (size > cache->max_bytes) return;
        if (cache->bytes + size > cache->max_bytes) return;
    }
    if (cache_lookup(cache, full, cache_now_ms(), &entry) == 0 && entry) {
        cache_release(cache, entry);
        pl->loaded++;
    }
}

static void cache_preload_dir(CachePreload *pl, const char *rel, int depth) {
    char dir[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
    DIR *d;
    struct dirent *de;
    if (!pl || depth > 8 || pl->cache->used >= pl->cache->capacity) return;
    if (rel && rel[0]) {
        int n = snprintf(dir, sizeof(dir), "%s/%s", pl->site->root, rel);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return;
    } else {
        int n = snprintf(dir, sizeof(dir), "%s", pl->site->root);
        if (n <= 0 || (size_t)n >= sizeof(dir)) return;
    }
    d = opendir(dir);
    if (!d) return;
    while ((de = readdir(d)) != NULL) {
        char relc[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
        char full[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
        struct stat st;
        int n;
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (pl->visited++ >= pl->visit_limit) break;
        if (pl->cache->used >= pl->cache->capacity) break;
        if (rel && rel[0])
            n = snprintf(relc, sizeof(relc), "%s/%s", rel, de->d_name);
        else
            n = snprintf(relc, sizeof(relc), "%s", de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(relc)) continue;
        n = snprintf(full, sizeof(full), "%s/%s", pl->site->root, relc);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        if (lstat(full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            cache_preload_dir(pl, relc, depth + 1);
        } else if (S_ISREG(st.st_mode)) {
            cache_preload_full(pl, full, (uint64_t)st.st_size);
        }
    }
    closedir(d);
}

size_t cache_preload(Cache *cache, const Site *site) {
    CachePreload pl;
    if (!cache || !site || !site->root[0]) return 0;
    memset(&pl, 0, sizeof(pl));
    pl.cache = cache;
    pl.site = site;
    pl.visit_limit = (size_t)cache->capacity * 8u + 64u;
    if (pl.visit_limit > 8192) pl.visit_limit = 8192;
    if (site->index[0]) {
        const char *idx = site->index;
        char full[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
        struct stat st;
        int n;
        while (*idx == '/') idx++;
        if (*idx) {
            n = snprintf(full, sizeof(full), "%s/%s", site->root, idx);
            if (n > 0 && (size_t)n < sizeof(full) &&
                lstat(full, &st) == 0 && S_ISREG(st.st_mode))
                cache_preload_full(&pl, full, (uint64_t)st.st_size);
        }
    }
    cache_preload_dir(&pl, "", 0);
    return pl.loaded;
}

void cache_destroy(Cache *cache) {
    CacheEntry *entry, *next;
    for (entry = cache->head; entry; entry = next) {
        next = entry->next;
        mf_close_file(entry->file);
        free(entry->path);
        free(entry->data);
        free(entry->gz_data);
        free(entry->header);
    }
    free(cache->entries);
    free(cache->buckets);
    free(cache->free_stack);
    memset(cache, 0, sizeof(*cache));
}

int cache_lookup_ex(Cache *cache, const char *path, uint64_t now,
                    int force_revalidate, CacheEntry **out) {
    CacheEntry *entry;
    MfStat st;
    unsigned bucket;
    MfFile file;

    cache->now = now;
    bucket = bucket_of(cache, path);
    for (entry = cache->buckets[bucket]; entry; entry = entry->hnext) {
        if (!strcmp(entry->path, path)) break;
    }
    if (entry && !entry->orphan) {
        if (force_revalidate ||
            (cache->revalidate && now >= entry->checked_at &&
             now - entry->checked_at >=
                 (uint64_t)cache->revalidate * 1000u)) {
            if (!entry_refresh(cache, entry)) {
                entry_retire(cache, entry);
                entry = NULL;
            }
        }
        if (entry) {
            entry->checked_at = now;
            lru_unlink(cache, entry);
            lru_push_head(cache, entry);
            entry->refs++;
            *out = entry;
            return 0;
        }
        /* retired entry: fall through to a fresh lookup of the path */
    }

    file = mf_open_read(path);
    if (file == MF_FILE_INVALID) {
        if (errno == ENOENT || errno == ENOTDIR) return 404;
        if (errno == EACCES || errno == EPERM) return 403;
        return 500;
    }
    {
        struct stat probe;
        if (fstat((int)file, &probe)) {
            mf_close_file(file);
            return 500;
        }
        if (!S_ISREG(probe.st_mode)) {
            mf_close_file(file);
            return 403;
        }
        stat_to_mfstat(&probe, &st);
    }

    entry = entry_alloc(cache);
    if (!entry) {
        /* Cache exhausted: stream through an uncached orphan entry. */
        entry = malloc(sizeof(CacheEntry));
        if (!entry) {
            mf_close_file(file);
            return 500;
        }
        memset(entry, 0, sizeof(*entry));
        entry->file = file;
        entry->stat = st;
        entry->orphan = 1;
        entry->refs = 0;
        build_etag(entry->etag, &st);
        build_header(cache, entry);
        entry->refs = 1;
        *out = entry;
        return 0;
    }

    entry->file = file;
    entry->stat = st;
    entry->path = strdup(path);
    if (!entry->path) {
        entry_destroy(cache, entry);
        return 500;
    }
    build_etag(entry->etag, &st);
    build_header(cache, entry);

    if (st.size <= cache->max_file) {
        entry->data = malloc(st.size ? st.size : 1);
        if (!entry->data || mf_read_file(file, entry->data, st.size)) {
            free(entry->data);
            entry->data = NULL;
        }
    }
    if (entry->data) cache->bytes += st.size;
    cache->used++;
    evict_lru(cache, 0);
    entry->hnext = cache->buckets[bucket];
    cache->buckets[bucket] = entry;
    lru_push_head(cache, entry);
    entry->refs++;
    *out = entry;
    return 0;
}

int cache_lookup(Cache *cache, const char *path, uint64_t now, CacheEntry **out) {
    return cache_lookup_ex(cache, path, now, 0, out);
}

CacheEntry *cache_lookup_hint(Cache *cache, const char *path, uint64_t now,
                              int force_revalidate, CacheEntry *hint,
                              int *rc) {
    CacheEntry *entry = NULL;
    if (!cache) {
        if (rc) *rc = 500;
        return NULL;
    }
    if (hint &&
        hint >= cache->entries &&
        hint < cache->entries + cache->capacity &&
        !hint->orphan && hint->path && strcmp(hint->path, path) == 0 &&
        !force_revalidate &&
        !(cache->revalidate && now >= hint->checked_at &&
          now - hint->checked_at >=
              (uint64_t)cache->revalidate * 1000u)) {
        cache->now = now;
        hint->checked_at = now;
        lru_unlink(cache, hint);
        lru_push_head(cache, hint);
        hint->refs++;
        if (rc) *rc = 0;
        return hint;
    }
    {
        int r = cache_lookup_ex(cache, path, now, force_revalidate, &entry);
        if (rc) *rc = r;
        return r ? NULL : entry;
    }
}

void cache_release(Cache *cache, CacheEntry *entry) {
    if (!entry || !entry->refs) return;
    if (--entry->refs) return;
    if (entry->orphan) {
        entry_free_fields(entry);
        /* Pool-allocated orphans go back on the free stack; heap ones are
         * distinguished by not being inside the entries array. */
        if (entry >= cache->entries && entry < cache->entries + cache->capacity)
            entry_push_free(cache, entry);
        else
            free(entry);
    }
}
int cache_gzip_variant(Cache *cache, CacheEntry *entry, const Site *site,
                       const unsigned char **out_data, size_t *out_len) {
    Buffer gz = {0};
    unsigned char *tmp = NULL;
    const unsigned char *src;

    if (!entry || !site || !out_data || !out_len) return -1;
    /* Never recompress uncached/streamed files per request: orphan entries are
     * released at request end, so caching the variant would not help and a
     * large file would burn CPU on every hit. Use a .gz sidecar instead. */
    if (entry->orphan) return 1;
    if (entry->gz_valid && entry->gz_level == site->gzip_level) {
        if (!entry->gz_data) return 1; /* known non-beneficial encoding */
        *out_data = entry->gz_data;
        *out_len = entry->gz_len;
        return 0;
    }
    if (!entry->stat.size || entry->stat.size < site->gzip_min_size ||
        entry->stat.size > site->gzip_max_size)
        return -1;

    src = entry->data;
    if (!src) {
        size_t done = 0;
        if (entry->file == MF_FILE_INVALID) return -1;
        tmp = (unsigned char *)malloc((size_t)entry->stat.size);
        if (!tmp) return -1;
        while (done < entry->stat.size) {
            ssize_t n = pread((int)entry->file, tmp + done,
                              (size_t)(entry->stat.size - done), (off_t)done);
            if (n > 0) done += (size_t)n;
            else if (n < 0 && errno == EINTR) continue;
            else { free(tmp); return -1; }
        }
        src = tmp;
    }

    if (mf_gzip_compress(src, (size_t)entry->stat.size, &gz,
                         (int)site->gzip_level) != 0) {
        free(tmp);
        free(gz.data);
        return -1;
    }
    free(tmp);

    entry->gz_valid = 1;
    entry->gz_level = site->gzip_level;
    if (!gz.len || gz.len >= entry->stat.size) {
        /* Compression not beneficial: remember decision without holding RAM. */
        free(gz.data);
        if (!entry->orphan && entry->gz_data) cache->bytes -= entry->gz_len;
        entry->gz_data = NULL;
        entry->gz_len = 0;
        return 1;
    }

    if (entry->gz_data && !entry->orphan) cache->bytes -= entry->gz_len;
    free(entry->gz_data);
    entry->gz_data = (unsigned char *)gz.data;
    entry->gz_len = gz.len;
    if (!entry->orphan) {
        cache->bytes += gz.len;
        if (cache->max_bytes && cache->bytes > cache->max_bytes)
            evict_lru(cache, 0);
    }
    *out_data = entry->gz_data;
    *out_len = entry->gz_len;
    return 0;
}
