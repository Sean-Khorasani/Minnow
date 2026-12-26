/* Cached backend hostname resolver with asynchronous refresh. */
#define _GNU_SOURCE
#include "resolver.h"

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

#include <arpa/inet.h>

#define RES_CACHE_ENTRIES 64
#define RES_TTL_MS        30000u
#define RES_RETRY_MS      5000u

typedef struct {
    int used;
    int valid;
    int refreshing;
    char host[MF_NAME_LEN];
    uint16_t port;
    int ipv6;
    unsigned char addr[16];
    uint64_t expires_ms;
} ResEntry;

static ResEntry res_cache[RES_CACHE_ENTRIES];
static pthread_mutex_t res_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t res_cv;
static pthread_t res_thread;
static int res_thread_started;
static int res_stop;
static int res_cv_ready;

static uint64_t res_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Blocking getaddrinfo; chooses an IPv4 result first, then IPv6. */
static int res_resolve_sync(const char *host, uint16_t port, int *ipv6_out,
                            unsigned char addr_out[16]) {
    struct addrinfo hints, *res = NULL, *ai;
    char portbuf[16];
    int rc;
    if (!host || !host[0] || !ipv6_out || !addr_out) return -1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portbuf, sizeof(portbuf), "%u", (unsigned)port);
    rc = getaddrinfo(host, portbuf, &hints, &res);
    if (rc != 0 || !res) return -1;
    ai = res;
    for (; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET && ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *a4 = (const struct sockaddr_in *)ai->ai_addr;
            memcpy(addr_out, &a4->sin_addr, 4);
            *ipv6_out = 0;
            freeaddrinfo(res);
            return 0;
        }
    }
    for (ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family == AF_INET6 &&
            ai->ai_addrlen >= sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *a6 =
                (const struct sockaddr_in6 *)ai->ai_addr;
            memcpy(addr_out, &a6->sin6_addr, 16);
            *ipv6_out = 1;
            freeaddrinfo(res);
            return 0;
        }
    }
    freeaddrinfo(res);
    return -1;
}

static ResEntry *res_find_locked(const char *host, uint16_t port) {
    int i;
    for (i = 0; i < RES_CACHE_ENTRIES; i++) {
        if (res_cache[i].used && res_cache[i].port == port &&
            strcmp(res_cache[i].host, host) == 0)
            return &res_cache[i];
    }
    return NULL;
}

static ResEntry *res_alloc_locked(const char *host, uint16_t port) {
    int i, oldest = -1;
    ResEntry *e = res_find_locked(host, port);
    if (e) return e;
    for (i = 0; i < RES_CACHE_ENTRIES; i++) {
        if (!res_cache[i].used) {
            e = &res_cache[i];
            break;
        }
        if (oldest < 0 || res_cache[i].expires_ms < res_cache[oldest].expires_ms)
            oldest = i;
    }
    if (!e) e = &res_cache[oldest];
    memset(e, 0, sizeof(*e));
    e->used = 1;
    snprintf(e->host, sizeof(e->host), "%s", host);
    e->port = port;
    return e;
}

static void res_apply(ResEntry *e, int ipv6, const unsigned char addr[16],
                      uint64_t now) {
    e->ipv6 = ipv6;
    memcpy(e->addr, addr, 16);
    e->valid = 1;
    e->expires_ms = now + RES_TTL_MS;
    e->refreshing = 0;
}

static void *res_worker(void *arg) {
    (void)arg;
    for (;;) {
        int i, which = -1;
        char host[MF_NAME_LEN];
        uint16_t port = 0;
        int ipv6 = 0;
        unsigned char addr[16];
        int ok;
        pthread_mutex_lock(&res_mu);
        while (!res_stop) {
            for (i = 0; i < RES_CACHE_ENTRIES; i++) {
                if (res_cache[i].used && res_cache[i].refreshing) {
                    which = i;
                    snprintf(host, sizeof(host), "%s", res_cache[i].host);
                    port = res_cache[i].port;
                    break;
                }
            }
            if (which >= 0) break;
            pthread_cond_wait(&res_cv, &res_mu);
        }
        if (res_stop) {
            pthread_mutex_unlock(&res_mu);
            break;
        }
        pthread_mutex_unlock(&res_mu);
        ok = res_resolve_sync(host, port, &ipv6, addr) == 0;
        pthread_mutex_lock(&res_mu);
        if (which >= 0 && res_cache[which].used &&
            res_cache[which].port == port &&
            strcmp(res_cache[which].host, host) == 0) {
            if (ok) {
                res_apply(&res_cache[which], ipv6, addr, res_now_ms());
            } else {
                res_cache[which].refreshing = 0;
                res_cache[which].expires_ms = res_now_ms() + RES_RETRY_MS;
            }
        }
        pthread_mutex_unlock(&res_mu);
    }
    return NULL;
}

static int res_start_worker_locked(void) {
    if (res_thread_started) return 0;
    if (!res_cv_ready) {
        if (pthread_cond_init(&res_cv, NULL) != 0) return -1;
        res_cv_ready = 1;
    }
    if (pthread_create(&res_thread, NULL, res_worker, NULL) != 0)
        return -1;
    res_thread_started = 1;
    return 0;
}

int resolver_warm(const char *host, uint16_t port, Address *out) {
    int ipv6 = 0, ok;
    unsigned char addr[16];
    ResEntry *e;
    uint64_t now;
    if (!host || !host[0]) return -1;
    ok = res_resolve_sync(host, port, &ipv6, addr) == 0;
    if (!ok) {
        if (out) memset(out, 0, sizeof(*out));
        return -1;
    }
    now = res_now_ms();
    pthread_mutex_lock(&res_mu);
    e = res_alloc_locked(host, port);
    res_apply(e, ipv6, addr, now);
    e->refreshing = 0;
    pthread_mutex_unlock(&res_mu);
    if (out) {
        memset(out, 0, sizeof(*out));
        out->port = port;
        out->ipv6 = ipv6;
        if (ipv6) memcpy(out->v6, addr, 16);
        else memcpy(out->v4, addr, 4);
    }
    return 0;
}

int resolver_lookup(const Address *configured, Address *out) {
    ResEntry *e;
    uint64_t now;
    int ipv6, need_refresh = 0;
    unsigned char addr[16];
    uint16_t port;
    if (!configured || !out) return -1;
    *out = *configured;
    if (!configured->is_hostname) return 0;
    port = configured->port;
    now = res_now_ms();
    pthread_mutex_lock(&res_mu);
    e = res_find_locked(configured->host, port);
    if (e && e->valid) {
        if (now >= e->expires_ms && !e->refreshing) {
            e->refreshing = 1;
            need_refresh = 1;
        }
        ipv6 = e->ipv6;
        memcpy(addr, e->addr, 16);
        if (need_refresh && res_start_worker_locked() == 0 && res_cv_ready)
            pthread_cond_signal(&res_cv);
        pthread_mutex_unlock(&res_mu);
        memset(out, 0, sizeof(*out));
        out->port = port;
        out->ipv6 = ipv6;
        if (ipv6) memcpy(out->v6, addr, 16);
        else memcpy(out->v4, addr, 4);
        return 0;
    }
    pthread_mutex_unlock(&res_mu);

    /* Cache miss (e.g., a route created without warm-up): resolve once
     * synchronously and seed the cache so later lookups stay nonblocking. */
    if (res_resolve_sync(configured->host, port, &ipv6, addr) != 0)
        return -1;
    pthread_mutex_lock(&res_mu);
    e = res_alloc_locked(configured->host, port);
    res_apply(e, ipv6, addr, res_now_ms());
    pthread_mutex_unlock(&res_mu);
    memset(out, 0, sizeof(*out));
    out->port = port;
    out->ipv6 = ipv6;
    if (ipv6) memcpy(out->v6, addr, 16);
    else memcpy(out->v4, addr, 4);
    return 0;
}

void resolver_reset(void) {
    pthread_mutex_lock(&res_mu);
    res_stop = 1;
    if (res_cv_ready) pthread_cond_broadcast(&res_cv);
    pthread_mutex_unlock(&res_mu);
    if (res_thread_started) pthread_join(res_thread, NULL);
    res_thread_started = 0;
    res_stop = 0;
    memset(res_cache, 0, sizeof(res_cache));
}
