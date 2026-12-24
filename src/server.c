/* Minnow: event-driven core.
 *
 * One epoll loop per worker process. Connections are level-triggered; a tiny
 * deadline-sorted list drives epoll_wait's timeout so header/backend timeouts
 * cost no extra timers. Static files come from the bounded cache (in-memory
 * for small files, sendfile for large ones); routes offload to FastCGI or an
 * HTTP reverse proxy through the backend interface.
 */
#define _GNU_SOURCE
#include "backend.h"
#include "cache.h"
#include "common.h"
#include "http.h"
#include "http2.h"
#include "logging.h"
#include "runtime.h"
#include "tls_api.h"
#include "util.h"
#include "ws.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#ifdef __linux__
#include <sys/sendfile.h>
#endif

/* One TCP listener per distinct listen address. Multiple sites may share
 * a port (name vhosts): the site is resolved per connection by matching
 * the Host header against server_name, with default_server fallback. */
typedef struct {
    int fd;
    Address address;
    unsigned first_site;    /* index into cfg.sites of the first site on this port */
    unsigned default_site;  /* default_server site on this listener, else first */
    uint64_t site_mask;     /* bit i = cfg.sites[i] is served by this listener */
    unsigned max_conns;     /* global cap, snapshotted after config load */
    int tls;                /* 1 = tls_listen (TLS handshake required) */
} Listener;

Config cfg; /* non-static: runtime.c reads it (admin CLI site resolution) */
static char g_cfg_path[MF_PATH_LEN] = ""; /* config path for `reload` */
extern MfCtl *mf_ctl; /* the shared control block (defined in runtime.c) */
static Cache *caches;        /* one per site: no cross-vhost content bleed */
static Listener listeners[64];
static unsigned listener_count;
static uint64_t cfg_reload_gen_seen = 0; /* SHM config generation already applied */
static MfTlsContext *tls_ctx;
static const MfTlsCapability *tls_cap;
static int admin_fd = -1;    /* unix admin control socket listener */
static char admin_socket_path[MF_PATH_LEN];
static pid_t server_main_pid; /* original pre-fork PID (removes bound socket) */
static volatile sig_atomic_t stopping;
static unsigned active_conns;

/* ---------- time ---------- */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

/* ---------- deadline-sorted connection list (singly linked) ---------- */

typedef struct Conn Conn;
struct Conn {
    int fd;
    Buffer in;            /* client bytes not yet parsed */
    size_t parsed;        /* bytes of in consumed by the parser */
    Buffer out;           /* bytes queued for the client */
    HttpRequest req;
    char path[MF_PATH_LEN]; /* decoded, traversal-checked request path */
    char client[48];
    CacheEntry *entry;    /* pinned static entry, or NULL */
    Backend *backend;
    WsTunnel *ws;          /* state 3: raw WebSocket tunnel */
    MfTlsConn *tls;         /* TLS connection state; NULL for plaintext */
    MfClient client_io;     /* TLS-aware sink/source given to ws/streaming backends */
    int tls_ready;          /* TLS handshake completed */
    int tls_eof;            /* close_notify / TLS end-of-stream reached */
    int tls_out_wait_read;  /* write pump blocked on inbound TLS records */
    int sock_eof;           /* raw socket reached EOF */
    const Site *site;       /* resolved at accept / SNI / Host */
    Cache *cache;           /* the site's cache instance */
    int is_h2;              /* 1 = HTTP/2 connection (ALPN h2 or prior-knowledge) */
    struct H2Conn *h2;        /* h2 connection state (non-NULL when is_h2) */
    int listener;           /* index into listeners[]; -1 until accept */
    int be_fd;             /* backend socket; -1 when none */
    int be_ep_done;        /* be_fd registered with epoll? */
    uint64_t file_off;     /* sendfile progress for streamed entries */
    uint64_t deadline;      /* ms, 0 = none */
    Conn *dl_next;
    int state; /* 0 = request, 1 = backend, 2 = sending */
    uint32_t ctl_slot;    /* connection-table row in the SHM block, UINT32_MAX = none */
    int ctl_status;        /* HTTP status of the request being answered
                            * (0 = none); counted once into the SHM stats */
    uint64_t ctl_bytes;    /* response body bytes of that request */
    int ep_ctl_done;
    int watch_out;          /* client fd has EPOLLOUT interest (state 1)? */
    int closing;
    char req_id[17];        /* unique request ID, empty until assigned */
    Buffer early;           /* interim 1xx responses to flush before final */
    HHeader *h2_hdr;        /* decoded h2 request headers owned until done */
    size_t h2_hdr_count;
};

static Conn *dl_head, *dl_tail;
/* Connections closed during the current epoll batch. epoll_wait can return
 * events for both the client fd and the backend fd of the same connection;
 * the Conn must stay readable (with closing=1) until every event in the
 * batch has been examined, so freeing is deferred to reap_closed(). */
static Conn *reap_head;

static void reap_closed(void) {
    while (reap_head) {
        Conn *next = reap_head->dl_next;
        free(reap_head);
        reap_head = next;
    }
}

static int h2_process_input(Conn *c);

static const Site *pick_site(const Listener *listener, Slice host,
                             const Site *prefer);
static int site_rejects_host(const Site *site, Slice host);
static void handle_tls_progress(Conn *c, int can_read);

/* Deadlines normally increase (every activity extends one), so adds are the
 * O(1) append case; removals scan, which is rare. */
static void dl_add(Conn *c) {
    c->dl_next = NULL;
    if (!dl_tail || c->deadline >= dl_tail->deadline) {
        if (dl_tail) dl_tail->dl_next = c;
        else dl_head = c;
        dl_tail = c;
        return;
    }
    Conn *p = dl_head;
    while (p->dl_next && p->dl_next->deadline <= c->deadline) p = p->dl_next;
    c->dl_next = p->dl_next;
    p->dl_next = c;
}

static void dl_remove(Conn *c) {
    Conn *prev = NULL, *cur = dl_head;
    while (cur) {
        if (cur == c) {
            if (prev) prev->dl_next = c->dl_next;
            else dl_head = c->dl_next;
            if (!c->dl_next) dl_tail = prev;
            c->dl_next = NULL;
            return;
        }
        prev = cur;
        cur = cur->dl_next;
    }
}

static void dl_set(Conn *c, uint64_t deadline) {
    if (c->deadline == deadline) return;
    /* Fast path: the tail holds the latest deadline, and backend activity
     * always pushes deadlines forward, so refreshing the tail stays sorted
     * without any list surgery. */
    if (c == dl_tail && deadline > c->deadline) {
        c->deadline = deadline;
        return;
    }
    dl_remove(c);
    c->deadline = deadline;
    dl_add(c);
}

static void dl_clear(Conn *c) {
    if (c->deadline) {
        dl_remove(c);
        c->deadline = 0;
    }
}

/* ---------- connection lifecycle ---------- */

int ep_fd; /* the worker's epoll instance (non-static: runtime.c registers
            * admin connections and the admin listener on it) */
static void conn_close(Conn *c);
static void send_error(Conn *c, int status);
static void conn_update(Conn *c);

/* Copy a request Slice into a NUL-terminated stack buffer for
 * logging (Slice values are not NUL-terminated at their end).
 * Returns buf, or NULL if s is empty or too long for cap. */
static const char *req_slice_cstr(char *buf, size_t cap, const Slice *s) {
    if (!s || !s->p || s->n >= cap) {
        buf[0] = 0;
        return NULL;
    }
    memcpy(buf, s->p, s->n);
    buf[s->n] = 0;
    return buf;
}

static void free_h2_headers(Conn *c) {
    if (c->h2_hdr) {
        hpack_headers_free(c->h2_hdr, c->h2_hdr_count);
        free(c->h2_hdr);
        c->h2_hdr = NULL;
    }
    c->h2_hdr_count = 0;
}

static void conn_close(Conn *c) {
    if (c->closing) return;
    c->closing = 1;
    dl_clear(c);
    if (c->tls) mf_tls_close_notify(c->tls);
    epoll_ctl(ep_fd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);
    if (c->ctl_slot != UINT32_MAX) {
        mf_conn_del(c->ctl_slot);
        c->ctl_slot = UINT32_MAX;
    }
    /* Stats safety net: count any request that ends by close without a
     * finish_request() (WebSocket tunnels, streamed backends, timeouts).
     * finish_request() already counted+reset the ordinary HTTP case, so
     * ctl_status is 0 there and this does not double-count. */
    if (c->ctl_status) {
        mf_stat_request(c->site - cfg.sites, c->ctl_status, c->ctl_bytes);
        c->ctl_status = 0;
        c->ctl_bytes = 0;
    }

    /* Log any request that was in progress but never reached finish_request
     * (e.g. WebSocket tunnel, aborted connection, timeout). Log at INFO
     * level; gated inside mf_log_request by the site log_level. */
    if (c->req_id[0] && !c->ctl_status) {
        const char *proto = c->req.minor ? "HTTP/1.1" : "HTTP/1.0";
        mf_log_request(c->req_id, c->client,
                       c->req.method, c->req.target, proto, 0, 0,
                       c->req.referer, c->req.user_agent,
                       c->site ? c->site->log_level : (unsigned)MF_LOG_INFO,
                       c->site ? c->site->log_format
                               : (unsigned)MF_LOG_FORMAT_COMMON);
    }
    if (c->entry) { cache_release(c->cache, c->entry); c->entry = NULL; }
    if (c->backend) { backend_destroy(c->backend); c->backend = NULL; }
    if (c->ws) { ws_destroy(c->ws); c->ws = NULL; }
    if (c->tls) { mf_tls_conn_destroy(c->tls); c->tls = NULL; }
    if (c->h2) { http2_conn_destroy(c->h2); c->h2 = NULL; }
    free_h2_headers(c);
    c->be_fd = -1;
    buffer_free(&c->in);
    buffer_free(&c->out);
    buffer_free(&c->early);
    if (active_conns) active_conns--;
    /* Defer free until the whole epoll batch has been dispatched. */
    c->dl_next = reap_head;
    reap_head = c;
}

/* Close every connection whose deadline has passed. Backend-phase timeouts
 * answer 504 instead of a silent drop. */
static void dl_sweep(void) {
    uint64_t now = now_ms();
    Conn *c = dl_head;
    while (c) {
        Conn *next = c->dl_next;
        if (c->deadline && c->deadline <= now && !c->closing) {
            if (c->state == 3) {
                if (c->ws && !ws_ready(c->ws)) {
                    ws_destroy(c->ws);
                    c->ws = NULL;
                    c->be_fd = -1;
                    c->be_ep_done = 0;
                    send_error(c, 504); /* handshake never completed */
                    continue;
                }
                conn_close(c);
                continue;
            }
            if (c->state == 1) {
                if (c->backend) backend_destroy(c->backend);
                c->backend = NULL;
                c->be_fd = -1;
                c->be_ep_done = 0;
                send_error(c, 504); /* queues the response, state -> 2 */
                continue;
            }
            conn_close(c);
        }
        c = next;
    }
}

/* ---------- error responses ---------- */

static const char *status_text(int status) {
    switch (status) {
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 411: return "Length Required";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 417: return "Expectation Failed";
    case 421: return "Misdirected Request";
    case 426: return "Upgrade Required";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    default: return "Error";
    }
}

static int slice_has_token(Slice value, const char *token) {
    size_t tl = strlen(token), i = 0;
    while (i < value.n) {
        size_t start, end;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' || value.p[i] == ',')) i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' || value.p[end - 1] == '\t')) end--;
        if (end - start == tl) {
            size_t k, eq = 1;
            for (k = 0; k < tl; k++) {
                char a = value.p[start + k], b = token[k];
                if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
                if (a != b) { eq = 0; break; }
            }
            if (eq) return 1;
        }
    }
    return 0;
}

static int check_upgrade_h2(Conn *c) {
    HttpHeaderIter iter;
    Slice name = {0}, value = {0};
    int saw_conn_upgrade = 0, saw_upgrade_h2 = 0, saw_settings = 0;
    if (c->req.header_len == 0) return 0;
    http_header_iter_init(&c->req, c->in.data, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "connection") && slice_has_token(value, "upgrade"))
            saw_conn_upgrade = 1;
        if (slice_ieq(name, "upgrade") && slice_ieq(value, "h2"))
            saw_upgrade_h2 = 1;
        if (slice_ieq(name, "http2-settings") && value.n > 0)
            saw_settings = 1;
    }
    /* RFC 9113 §3.2.1 requires HTTP2-Settings header field. */
    return saw_conn_upgrade && saw_upgrade_h2 && saw_settings;
}

static void send_upgrade_h2(Conn *c) {
    Buffer *out = &c->out;
    buffer_free(out);
    buffer_printf(out, "HTTP/1.1 101 Switching Protocols\r\n"
                       "Upgrade: h2\r\n"
                       "Connection: Upgrade\r\n"
                       "X-Request-Id: %s\r\n"
                       "\r\n",
                       c->req_id[0] ? c->req_id : "-");
    c->state = 2;
    c->closing = 0; /* queued for write; closed once flushed */
    c->ctl_status = 101;
    c->ctl_bytes = 0;
    c->is_h2 = 1;
    c->parsed = 0;
    if (c->h2) http2_conn_destroy(c->h2);
    c->h2 = http2_conn_create(c->site->http2_max_streams,
                               c->site->http2_max_header_list);
    dl_clear(c);
    conn_update(c);
}



static void send_error(Conn *c, int status) {
    const char *text = status_text(status);
    Buffer *out = &c->out;
    buffer_free(out);
    /* X-Request-Id for tracing: echo client-supplied ID or our generated one. */
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    if (status == 426) {
        buffer_printf(out, "HTTP/1.1 426 Upgrade Required\r\n"
                           "Upgrade: websocket\r\n"
                           "Sec-WebSocket-Version: 13\r\n"
                           "Content-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: %zu\r\n"
                           "X-Request-Id: %s\r\n"
                           "Connection: %s\r\n\r\n%s",
                      strlen(text), reqid,
                      c->req.keep_alive ? "keep-alive" : "close",
                      text);
    } else if (status == 503) {
        /* Paused site (admin `pause <site>`): tell the client to back off.
         * Keep-alive connections and WebSocket tunnels survive a pause. */
        buffer_printf(out, "HTTP/1.1 503 Service Unavailable\r\n"
                           "Retry-After: 5\r\n"
                           "Content-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: %zu\r\n"
                           "X-Request-Id: %s\r\n"
                           "Connection: %s\r\n\r\n%s",
                      strlen(text), reqid,
                      c->req.keep_alive ? "keep-alive" : "close",
                      text);
    } else {
        buffer_printf(out, "HTTP/1.1 %d %s\r\n"
                           "Content-Type: text/plain; charset=utf-8\r\n"
                           "Content-Length: %zu\r\n"
                           "X-Request-Id: %s\r\n"
                           "Connection: %s\r\n\r\n%s",
                      status, text, strlen(text), reqid,
                      c->req.keep_alive ? "keep-alive" : "close", text);
    }
    c->state = 2;
    c->closing = 0; /* queued for write; closed once flushed */
    c->ctl_status = status; /* counted once at finish_request */
    c->ctl_bytes = strlen(text);
    dl_clear(c);
    conn_update(c);
}

static void send_redirect(Conn *c, const char *url) {
    Buffer *out = &c->out;
    buffer_free(out);
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    buffer_printf(out, "HTTP/1.1 301 Moved Permanently\r\n"
                       "Location: %s\r\n"
                       "Content-Length: 0\r\n"
                       "X-Request-Id: %s\r\n"
                       "Connection: %s\r\n\r\n",
                  url, reqid,
                  c->req.keep_alive ? "keep-alive" : "close");
    c->state = 2;
    c->closing = 0; /* queued for write; closed once flushed */
    c->ctl_status = 301;
    c->ctl_bytes = 0;
    dl_clear(c);
    conn_update(c);
}



/* ---------- epoll registration ---------- */

/* Keeps the backend socket's epoll interest in sync with backend_want().
 * The fd is tagged with a low bit in data.ptr so the event loop can tell
 * backend events from client events. Closing the fd drops it from epoll
 * automatically, so no explicit DEL is needed here. */
static void backend_update(Conn *c) {
    struct epoll_event ev;
    if (c->be_fd < 0 || c->closing || !c->backend) return;
    ev.data.ptr = (void *)((uintptr_t)c | (uintptr_t)1);
    ev.events = EPOLLERR | EPOLLHUP;
    {
        int want = backend_want(c->backend);
        if (want & BEV_READ) ev.events |= EPOLLIN;
        if (want & BEV_WRITE) ev.events |= EPOLLOUT;
    }
    if (!epoll_ctl(ep_fd, c->be_ep_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                   c->be_fd, &ev)) {
        c->be_ep_done = 1;
    }
}

static void ws_update(Conn *c) {
    struct epoll_event ev;
    int want;
    if (!c->ws || c->closing) return;
    ev.data.ptr = (void *)((uintptr_t)c | (uintptr_t)1);
    ev.events = EPOLLERR | EPOLLHUP;
    want = ws_want_backend(c->ws);
    if (want & WS_EV_READ) ev.events |= EPOLLIN;
    if (want & WS_EV_WRITE) ev.events |= EPOLLOUT;
    if (!epoll_ctl(ep_fd, c->be_ep_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                   c->be_fd, &ev)) {
        c->be_ep_done = 1;
    }
}

static void conn_update(Conn *c) {
    struct epoll_event ev;
    uint32_t events = EPOLLERR | EPOLLHUP;
    if (c->closing) return;
    if (c->state == 0) {
        if (c->tls) {
            int wr = mf_tls_want_read(c->tls);
            int ww = mf_tls_want_write(c->tls);
            if (wr || ww) {
                if (wr) events |= EPOLLIN;
                if (ww) events |= EPOLLOUT;
            } else {
                events |= EPOLLIN; /* before first pump: wait for ClientHello */
            }
        } else {
            events |= EPOLLIN;
        }
    } else if (c->state == 3) {
        if (c->ws) {
            if (ws_wants_client_read(c->ws)) events |= EPOLLIN;
            if (ws_wants_client_write(c->ws)) events |= EPOLLOUT;
        }
        if (c->tls) {
            if (mf_tls_want_read(c->tls)) events |= EPOLLIN;
            if (mf_tls_want_write(c->tls)) events |= EPOLLOUT;
        }
    } else if (c->state == 1) {
        /* The backend socket drives progress; the client fd is watched for
         * errors plus EPOLLOUT while a streaming backend has bytes pending
         * for it. TLS connections may also need EPOLLIN/EPOLLOUT to flush
         * the record layer or process post-handshake messages. */
        int blk = (c->backend && backend_client_blocked(c->backend)) ? 1 : 0;
        c->watch_out = blk;
        if (!c->tls) {
            if (blk) events |= EPOLLOUT;
        } else {
            int wr = mf_tls_want_read(c->tls);
            int ww = mf_tls_want_write(c->tls);
            if (wr) events |= EPOLLIN;
            if (ww) events |= EPOLLOUT;
            if (blk && !wr) events |= EPOLLOUT;
        }
    } else { /* sending */
        if (c->tls) {
            int wr = mf_tls_want_read(c->tls);
            int ww = mf_tls_want_write(c->tls);
            int pending = c->out.len != 0 ||
                          (c->entry && !c->entry->data &&
                           c->file_off < (uint64_t)c->entry->stat.size);
            if (wr) events |= EPOLLIN;
            /* A pending response (or a large streamed file with its header
             * flushed) must arm EPOLLOUT even when the last decrypt pump
             * left want_read set; only a write pump that genuinely needs
             * inbound records (tls_out_wait_read) waits for EPOLLIN. */
            if (ww || (pending && !c->tls_out_wait_read))
                events |= EPOLLOUT;
        } else {
            events = c->out.len ? EPOLLOUT : EPOLLIN;
        }
    }
    ev.data.ptr = c;
    ev.events = events;
    if (epoll_ctl(ep_fd, c->ep_ctl_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                  c->fd, &ev)) {
        conn_close(c);
        return;
    }
    c->ep_ctl_done = 1;
}

/* ---------- static file serving ---------- */

static uint16_t actual_port; /* set from getsockname in main */

static void serve_304(Conn *c, const char *etag) {
    Buffer *out = &c->out;
    buffer_free(out);
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    buffer_printf(out, "HTTP/1.1 304 Not Modified\r\n"
                       "ETag: %s\r\n"
                       "X-Request-Id: %s\r\n"
                       "Connection: %s\r\n\r\n",
                  etag, reqid, c->req.keep_alive ? "keep-alive" : "close");
    c->state = 2;
    c->ctl_status = 304;
    c->ctl_bytes = 0; /* no body */
    conn_update(c);
}

/* Returns 1 if the request was fully answered (queued or closed). */
static int serve_static(Conn *c) {
    CacheEntry *entry = NULL;
    char fs[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
    const Site *site = c->site;
    size_t root_len;
    int r;

    if (c->req.method.n && !slice_ieq(c->req.method, "GET") &&
        !slice_ieq(c->req.method, "HEAD")) {
        send_error(c, 405);
        conn_update(c);
        return 1;
    }

    /* Filesystem path = root + decoded URL path (which starts with '/'). */
    root_len = strlen(site->root);
    if (root_len + strlen(c->path) + 1 > sizeof(fs)) {
        send_error(c, 404);
        conn_update(c);
        return 1;
    }
    memcpy(fs, site->root, root_len);
    strcpy(fs + root_len, c->path);

    r = cache_lookup(c->cache, fs, now_ms(), &entry);
    if (r == 403 && site->index[0]) {
        /* Directory: fall back to the configured index file. */
        size_t len = strlen(fs);
        if (len + 1 + strlen(site->index) < sizeof(fs)) {
            fs[len] = '/';
            memcpy(fs + len + 1, site->index, strlen(site->index) + 1);
            r = cache_lookup(c->cache, fs, now_ms(), &entry);
        }
    }
    if (r) {
        send_error(c, r == 404 ? 404 : r == 403 ? 403 : 500);
        conn_update(c);
        return 1;
    }

    /* Conditional request: ETag match -> 304. */
    if (c->req.if_none_match.n &&
        c->req.if_none_match.n == strlen(entry->etag) &&
        !memcmp(c->req.if_none_match.p, entry->etag, strlen(entry->etag))) {
        serve_304(c, entry->etag); /* queue the response before releasing */
        cache_release(c->cache, entry);
        return 1;
    }

    c->entry = entry;
    c->file_off = 0;
    c->state = 2;
    /* Cached header block carries no blank line or Connection header;
     * both are request-dependent, so append them here. */
    buffer_append(&c->out, entry->header, entry->header_len);
    {
        const char *reqid = c->req_id[0] ? c->req_id : "-";
        buffer_printf(&c->out, "X-Request-Id: %s\r\n", reqid);
    }
    buffer_puts(&c->out, c->req.keep_alive ? "Connection: keep-alive\r\n\r\n"
                                           : "Connection: close\r\n\r\n");
    if (entry->data) {
        /* Small file: everything is already in memory. */
        if (!slice_ieq(c->req.method, "HEAD"))
            buffer_append(&c->out, entry->data, entry->stat.size);
    } else {
        /* Large file: stream it with sendfile after the header block. */
        if (slice_ieq(c->req.method, "HEAD"))
            c->file_off = entry->stat.size;
    }
    c->ctl_status = 200;
    c->ctl_bytes = slice_ieq(c->req.method, "HEAD")
                       ? 0 : (uint64_t)entry->stat.size; /* body bytes sent */
    conn_update(c);
    return 1;
}

/* ---------- dispatch ---------- */

/* Adopt a client-supplied X-Request-Id (tracing). The value must be
 * 1..16 chars containing no whitespace or control characters (IDs
 * are 16 hex chars). Returns 1 if adopted. */
static int req_id_adopt(Conn *c, const char *val, size_t vlen) {
    size_t i;
    if (c->req_id[0] || !val || vlen == 0 || vlen > 16) return 0;
    for (i = 0; i < vlen; i++) {
        unsigned char ch = (unsigned char)val[i];
        if (ch <= 0x20 || ch >= 0x7f) return 0;
    }
    memcpy(c->req_id, val, vlen);
    c->req_id[vlen] = 0;
    return 1;
}

/* Scan the raw HTTP/1.1 request headers for X-Request-Id. */
static void req_id_from_request_headers(Conn *c) {
    HttpHeaderIter iter;
    Slice name = {0}, value = {0};
    if (c->req_id[0] || c->req.header_len == 0) return;
    http_header_iter_init(&c->req, c->in.data, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "x-request-id") &&
            req_id_adopt(c, value.p, value.n))
            break;
    }
}

/* Ensure a request ID exists: honor a client-supplied X-Request-Id,
 * otherwise generate a unique one. */
static void ensure_req_id(Conn *c) {
    if (!c->req_id[0]) req_id_from_request_headers(c);
    if (!c->req_id[0]) {
        mf_req_id(c->req_id);
        {
            char mbuf[64], tbuf[1024];
            const char *method = req_slice_cstr(mbuf, sizeof mbuf,
                                                 &c->req.method);
            const char *target = req_slice_cstr(tbuf, sizeof tbuf,
                                                 &c->req.target);
            mf_log(MF_LOG_DEBUG,
                   "req=%s client=%s %s %s %s",
                   c->req_id, c->client,
                   method ? method : "-",
                   target ? target : "-",
                   c->req.minor ? "HTTP/1.1" : "HTTP/1.0");
        }
    }
}

static void dispatch_request(Conn *c) {
    /* Assign a unique request ID for tracing (honors a client-supplied
     * X-Request-Id). */
    ensure_req_id(c);
    Slice query = {NULL, 0};
    Route *route;
    int r = http_decode_path(c->req.target, c->path, sizeof(c->path), &query);
    if (r) {
        send_error(c, r);
        conn_update(c);
        return;
    }

    /* Name-based vhost routing: resolve the server block from
     * the Host header. HTTP/1.0 requests may omit Host, which is fine:
     * pick_site falls back to the default_server / first site. */
    {
        char buf[MF_NAME_LEN];
        Slice host = c->req.host;
        const char *colon = memchr(host.p, ':', host.n);
        size_t n = colon ? (size_t)(colon - host.p) : host.n;
        Slice norm;
        const Site *picked;
        /* Lower-case into a stack buffer: config stores names lower-cased. */
        {
            size_t cap = sizeof(buf) - 1, i;
            if (n > cap) n = cap;
            for (i = 0; i < n; i++) {
                char ch = host.p[i];
                if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
                buf[i] = ch;
            }
            buf[n] = 0;
        }
        norm.p = buf;
        norm.n = n;
        picked = pick_site(&listeners[c->listener], norm,
                           c->tls ? c->site : NULL);
        if (!picked || site_rejects_host(picked, norm)) {
            send_error(c, 421);
            conn_update(c);
            return;
        }
        if (picked != c->site) {
            c->site = picked;
            c->cache = &caches[picked - cfg.sites];
            if (c->ctl_slot != UINT32_MAX)
                mf_conn_set_site(c->ctl_slot, (unsigned)(picked - cfg.sites));
        }
    }
    /* Runtime control: a paused or draining site answers NEW requests with
     * 503 + Retry-After. Established connections, WebSocket tunnels and the
     * cache all survive — only fresh requests are held back. */
    {
        int state = mf_site_state((unsigned)(c->site - cfg.sites));
        if (state == MF_SITE_PAUSED || state == MF_SITE_DRAINING) {
            send_error(c, 503);
            conn_update(c);
            return;
        }
    }
    /* HTTP to HTTPS redirect (config directive 'redirect'). Applied after
     * the site block is resolved so per-server redirect URLs work. */
    if (c->site->redirect_line > 0 && c->site->redirect_url[0]) {
        send_redirect(c, c->site->redirect_url);
        return;
    }
    /* h2c Upgrade (RFC 9113 §3.2): only when h2 is enabled for this site. */
    if (c->site->http2 && !c->is_h2 && check_upgrade_h2(c)) {
        send_upgrade_h2(c);
        return;
    }
    route = config_route(c->site, c->path);
    /* 103 Early Hints: stage an interim response in c->early (never c->out).
     * handle_write() / client_write_cb() flush it before the final response,
     * so normal dispatch continues and the final status/bytes stay intact. */
    if (c->site->early_hints && (!route || route->type != ROUTE_WS)) {
        c->early.len = 0;
        buffer_puts(&c->early, "HTTP/1.1 103 Early Hints\r\n");
        {
            int links = 0, k;
            for (k = 0; k < (int)c->site->early_hint_count; k++) {
                buffer_printf(&c->early, "Link: %s\r\n", c->site->early_hint[k]);
                links++;
            }
            if (!c->site->early_hint_count && c->req.header_len > 0) {
                HttpHeaderIter it;
                Slice nm = {0}, val = {0};
                http_header_iter_init(&c->req, c->in.data, &it);
                while (http_header_next(&it, &nm, &val)) {
                    if (slice_ieq(nm, "link") && val.n > 0) {
                        buffer_printf(&c->early, "Link: %.*s\r\n",
                                      (int)val.n, val.p);
                        links++;
                    }
                }
            }
            if (links) {
                buffer_puts(&c->early, "X-Request-Id: ");
                buffer_puts(&c->early, c->req_id[0] ? c->req_id : "-");
                buffer_puts(&c->early, "\r\n\r\n");
            } else {
                c->early.len = 0; /* nothing to hint: send no empty 103 */
            }
        }
    }
    if (!route) {
        serve_static(c);
        return;
    }
    if (route->type == ROUTE_WS) {
        int status = 0;
        size_t consumed = c->req.header_len + c->req.body_len;
        c->ws = ws_create(route, &c->req, c->in.data, c->client,
                          &c->client_io, &status);
        if (!c->ws) {
            send_error(c, status ? status : 502);
            conn_update(c);
            return;
        }
        c->state = 3;
        c->ctl_status = 101; /* counted once, when the tunnel closes */
        c->ctl_bytes = 0;
        c->be_fd = ws_fd(c->ws);
        c->be_ep_done = 0;
        /* Bytes after the upgrade request (rare) are frames already. */
        if (c->in.len > consumed)
            ws_client_feed(c->ws, c->in.data + consumed, c->in.len - consumed);
        c->in.len = 0;
        dl_set(c, now_ms() + (uint64_t)c->site->backend_timeout * 1000);
        ws_update(c);
        conn_update(c);
        return;
    }
    c->backend = backend_create(route->type, route, &c->req, c->in.data,
                                c->client, actual_port, c->path,
                                &c->client_io);
    if (!c->backend) {
        send_error(c, 502);
        conn_update(c);
        return;
    }
    c->state = 1;
    c->be_fd = backend_fd(c->backend);
    c->be_ep_done = 0;
    /* backend_timeout bounds the backend phase (refreshed on activity). */
    dl_set(c, now_ms() + (uint64_t)c->site->backend_timeout * 1000);
    backend_update(c);
    conn_update(c);
}

/* ---------- TLS client pumps ---------- */

/* MfClient.write/read callbacks handed to streaming backends and WebSocket
 * tunnels. They are the only way those modules move client bytes; TLS
 * connections therefore cannot be bypassed with a raw write/read on the fd. */
static ssize_t client_write_cb(void *ctx, const void *data, size_t len) {
    Conn *c = (Conn *)ctx;
    if (!c) return -1;
    if (c->early.len) {
        /* Flush staged interim (103) bytes before streaming body bytes. */
        size_t off = 0;
        while (off < c->early.len) {
            if (c->tls) {
                int w = mf_tls_write(c->tls, c->early.data + off,
                                     c->early.len - off);
                if (w > 0) { off += (size_t)w; continue; }
                if (w == 0) break;
                return -1;
            } else {
                ssize_t w = write(c->fd, c->early.data + off,
                                  c->early.len - off);
                if (w > 0) { off += (size_t)w; continue; }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                return -1;
            }
        }
        if (off) {
            memmove(c->early.data, c->early.data + off, c->early.len - off);
            c->early.len -= off;
        }
        if (c->early.len) return 0; /* partial interim flush: retry later */
    }
    if (c->tls) {
        int n = mf_tls_write(c->tls, data, len);
        if (n > 0) return n;
        if (n == 0) return 0;
        return -1;
    }
    for (;;) {
        ssize_t n = write(c->fd, data, len);
        if (n >= 0) return n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
}

static ssize_t client_read_cb(void *ctx, void *buf, size_t cap) {
    Conn *c = (Conn *)ctx;
    if (!c) return -1;
    if (!cap) return 0;
    if (c->tls) {
        if (c->in.len) {
            size_t n = c->in.len < cap ? c->in.len : cap;
            memcpy(buf, c->in.data, n);
            memmove(c->in.data, c->in.data + n, c->in.len - n);
            c->in.len -= n;
            if (c->in.len) c->in.data[c->in.len] = 0;
            return (ssize_t)n;
        }
        if (c->tls_eof) return 0;
        return -2; /* no plaintext currently buffered */
    }
    for (;;) {
        ssize_t n = read(c->fd, buf, cap);
        if (n >= 0) return n;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
        return -1;
    }
}

/* Reads raw ciphertext off the socket into the TLS input queue. A few chunks
 * per call keep the bounded input queue safe and let epoll level-triggering
 * deliver the remainder without starving other connections. */
static int tls_read_socket(Conn *c) {
    unsigned chunks = 0;
    if (!c->tls || c->sock_eof) return 0;
    if (mf_tls_want_write(c->tls)) return 0;
    while (chunks < 4) {
        char buf[16384];
        ssize_t n = read(c->fd, buf, sizeof(buf));
        if (n > 0) {
            if (mf_tls_feed(c->tls, buf, (size_t)n)) return -1;
            chunks++;
            continue;
        }
        if (n == 0) {
            c->sock_eof = 1;
            if (mf_tls_feed_eof(c->tls)) return -1;
            return 0;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return 0;
}

/* Decrypts all available plaintext into c->in. Returns -1 on fatal TLS
 * error; sets c->tls_eof on clean close_notify/EOF. */
static int tls_decrypt_pending(Conn *c) {
    if (!c->tls) return 0;
    if (c->tls_eof) return 0;
    for (;;) {
        int r = mf_tls_read(c->tls, &c->in);
        if (r > 0) continue;
        if (r == 0) return 0;
        if (r == MF_TLS_IO_EOF) {
            c->tls_eof = 1;
            return 0;
        }
        return -1;
    }
}

static int tls_feed_and_decrypt(Conn *c) {
    if (tls_read_socket(c)) return -1;
    return tls_decrypt_pending(c);
}

/* Applies the SNI-selected site after the handshake completes. */
static void tls_select_site(Conn *c) {
    int idx;
    if (!c->tls) return;
    idx = mf_tls_conn_site(c->tls);
    if (idx >= 0 && idx < (int)cfg.site_count &&
        c->site != &cfg.sites[idx]) {
        c->site = &cfg.sites[idx];
        c->cache = &caches[idx];
        if (c->ctl_slot != UINT32_MAX)
            mf_conn_set_site(c->ctl_slot, (unsigned)idx);
        dl_set(c, now_ms() + (uint64_t)c->site->header_timeout * 1000u);
    }
    /* Detect h2 via ALPN: if the negotiated ALPN is "h2", switch to h2 mode
     * and create h2 connection state for stream multiplexing. */
    if (!c->is_h2 && c->site->http2) {
        const char *alpn = mf_tls_alpn(c->tls);
        if (alpn && strcmp(alpn, "h2") == 0) {
            c->is_h2 = 1;
            c->parsed = 0;
            if (c->h2) http2_conn_destroy(c->h2);
            c->h2 = http2_conn_create(c->site->http2_max_streams,
                                      c->site->http2_max_header_list);
        }
    }
}

/* ---------- read pump ---------- */

static int parse_and_dispatch(Conn *c) {
    if (c->is_h2) {
        /* h2 connections carry frames in c->in; parse them here. */
        h2_process_input(c);
        return 0;
    }
    int r = http_parse(&c->req, c->in.data, c->in.len, c->site->max_header,
                       c->site->max_body);
    if (r == 1) return 1; /* need more data */
    if (r == 421) {
        send_error(c, 421);
        conn_update(c);
        return 0;
    }
    if (r) {
        send_error(c, r);
        conn_update(c);
        return 0;
    }
    /* Request complete. raw_headers for backends points at c->in.data[0],
     * which stays valid until the response is finished. */
    dispatch_request(c);
    return 0;
}

/* ---------- h2 input processing ---------- */

/*
 * Parse h2 frames from c->in and map HEADERS+END_STREAM onto the existing
 * dispatch_request() path. Static/proxy/FastCGI/SSE/WS backends are unchanged.
 */
static int h2_process_input(Conn *c) {
    /* Minimal frame/HPACK bridge until the Phase 4 stream engine replaces
     * this path; handles new API return contracts and memory ownership. */
    if (!c->h2) return 0;
    if (c->parsed == 0 && c->in.len >= H2_PREFACE_LEN &&
        memcmp(c->in.data, H2_PREFACE, H2_PREFACE_LEN) == 0) {
        c->parsed = H2_PREFACE_LEN;
        c->h2->preface_received = 1;
    }
    while (c->parsed < c->in.len) {
        size_t remaining = c->in.len - c->parsed, consumed = 0;
        H2Frame frame;
        int rc = http2_frame_parse(c->h2, (const uint8_t *)c->in.data + c->parsed,
                                   remaining, &consumed, &frame);
        if (rc == 0) return 0; /* need more bytes */
        if (rc < 0) {
            mf_log(MF_LOG_DEBUG, "h2 frame error %u on stream %u",
                   http2_last_error(c->h2), frame.stream_id);
            conn_close(c);
            return 0;
        }
        c->parsed += consumed;

        if (frame.type == H2_FRAME_HEADERS) {
            HHeader *hdr;
            size_t hdr_count = 0, i;
            size_t cap = c->site && c->site->http2_max_header_list
                             ? c->site->http2_max_header_list : 65536;
            if (!(frame.flags & H2_FLAG_END_STREAM) || !frame.end_headers)
                continue;
            hdr = calloc(64, sizeof(*hdr));
            if (!hdr) { conn_close(c); return 0; }
            if (hpack_decode(&c->h2->hpack, frame.hdr_block, frame.hdr_block_len,
                             hdr, 64, &hdr_count, cap) != 0 ||
                hpack_validate_request(hdr, hdr_count, 0) != 0) {
                hpack_headers_free(hdr, hdr_count);
                free(hdr);
                send_error(c, 400);
                return 0;
            }
            free_h2_headers(c);
            c->h2_hdr = hdr;
            c->h2_hdr_count = hdr_count;
            memset(&c->req, 0, sizeof(c->req));
            c->req.minor = 1;
            for (i = 0; i < hdr_count; i++) {
                Slice nm = {hdr[i].name, hdr[i].name_len};
                Slice val = {hdr[i].value, hdr[i].value_len};
                if (slice_ieq(nm, "x-request-id"))
                    (void)req_id_adopt(c, val.p, val.n);
                if (nm.n == 7 && !memcmp(nm.p, ":method", 7)) {
                    c->req.method = val;
                } else if (nm.n == 5 && !memcmp(nm.p, ":path", 5)) {
                    c->req.target = val;
                } else if (nm.n == 10 && !memcmp(nm.p, ":authority", 10)) {
                    c->req.host = val;
                } else if (nm.n == 7 && !memcmp(nm.p, ":scheme", 7)) {
                    c->req.minor = (val.n == 5 && !memcmp(val.p, "https", 5));
                } else if (slice_ieq(nm, "referer")) {
                    c->req.referer = val;
                } else if (slice_ieq(nm, "user-agent")) {
                    c->req.user_agent = val;
                }
            }
            c->req.keep_alive = 1;
            c->req.body = NULL;
            c->req.body_len = 0;
            c->req.header_len = 0;
            /* Remove consumed frame bytes from input; heap headers remain
             * owned by c->h2_hdr until finish_request/conn_close. */
            if (c->parsed) {
                size_t rem = c->in.len - c->parsed;
                if (rem) memmove(c->in.data, c->in.data + c->parsed, rem);
                c->in.len = rem;
                if (c->in.data) c->in.data[rem] = 0;
                c->parsed = 0;
            }
            dispatch_request(c);
            return 0;
        }
        /* Other frames (incl. SETTINGS): consume and continue to next frame. */
    }
    if (c->parsed >= c->in.len) c->parsed = 0;
    return 0;
}

static void handle_tls_progress(Conn *c, int can_read) {
    if (!c->tls || c->closing) return;
    if (!c->tls_ready) {
        if (can_read) {
            if (tls_read_socket(c)) {
                conn_close(c);
                return;
            }
        }
        {
            int r = mf_tls_handshake(c->tls);
            if (r == MF_TLS_OK) {
                c->tls_ready = 1;
                tls_select_site(c);
            } else if (r == MF_TLS_WANT_READ || r == MF_TLS_WANT_WRITE) {
                conn_update(c);
                return;
            } else {
                conn_close(c);
                return;
            }
        }
    }
    if (can_read && tls_read_socket(c)) {
        conn_close(c);
        return;
    }
    if (tls_decrypt_pending(c)) {
        conn_close(c);
        return;
    }
    if (c->state == 0) {
        if (c->in.len) {
            if (parse_and_dispatch(c) == 1) {
                if (c->tls_eof || c->sock_eof) {
                    conn_close(c);
                    return;
                }
                conn_update(c);
            }
            return;
        }
        if (c->tls_eof) {
            conn_close(c);
            return;
        }
        conn_update(c);
    }
}

static void handle_request_bytes(Conn *c) {
    if (c->tls) {
        handle_tls_progress(c, 1);
        return;
    }
    for (;;) {
        if (buffer_reserve(&c->in, 16384)) {
            conn_close(c);
            return;
        }
        {
            ssize_t n = read(c->fd, c->in.data + c->in.len,
                             c->in.cap - c->in.len - 1);
            if (n > 0) {
                c->in.len += (size_t)n;
                c->in.data[c->in.len] = 0;
                continue;
            }
            if (n == 0) {
                conn_close(c); /* client vanished */
                return;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            conn_close(c);
            return;
        }
    }
    /* h2c prior-knowledge detection (RFC 9113 §3.2.1): if the client
     * sent the 24-byte connection preface and the site enables prior-knowledge,
     * switch to HTTP/2 and skip the HTTP/1.1 parser. */
    if (!c->is_h2 && c->site->http2_prior_knowledge &&
        c->in.len >= H2_PREFACE_LEN &&
        memcmp(c->in.data, H2_PREFACE, H2_PREFACE_LEN) == 0) {
        c->is_h2 = 1;
        c->parsed = 0;
        if (c->h2) http2_conn_destroy(c->h2);
        c->h2 = http2_conn_create(c->site->http2_max_streams,
                                   c->site->http2_max_header_list);
    }
    (void)parse_and_dispatch(c);
}

/* ---------- write pump ---------- */

static void finish_request(Conn *c) {
    CacheEntry *entry = c->entry;
    Backend *backend = c->backend;
    size_t consumed = c->req.header_len + c->req.body_len;
    int keep = c->req.keep_alive && !stopping &&
               !(c->tls && (c->tls_eof || c->sock_eof));

    /* Request/response log: emit at the site's configured verbosity/format.
     * Always logged at INFO level (controlled by site log_level gate inside
     * mf_log_request). This must run before the stats block below clears
     * ctl_status/ctl_bytes. */
    if (c->req_id[0]) {
        const char *proto = c->req.minor ? "HTTP/1.1" : "HTTP/1.0";
        mf_log_request(c->req_id, c->client,
                       c->req.method, c->req.target, proto,
                       c->ctl_status, c->ctl_bytes,
                       c->req.referer, c->req.user_agent,
                       c->site ? c->site->log_level : (unsigned)MF_LOG_INFO,
                       c->site ? c->site->log_format
                               : (unsigned)MF_LOG_FORMAT_COMMON);
        c->req_id[0] = 0; /* request is complete; a new one gets a new ID */
    }

    /* Stats: count the response bytes the client is about to receive.
     * The write pump has already drained c->out by the time this runs,
     * so the byte count comes from c->ctl_bytes (set when the response
     * was queued). */
    if (c->ctl_status) {
        mf_stat_request(c->site - cfg.sites, c->ctl_status, c->ctl_bytes);
        c->ctl_status = 0;
        c->ctl_bytes = 0;
    }

    free_h2_headers(c);
    c->early.len = 0;
    c->entry = NULL;
    c->backend = NULL;
    c->state = 0;
    memset(&c->req, 0, sizeof(c->req));
    c->file_off = 0;

    /* Drop the served request from the input buffer, keeping any pipelined
     * remainder for the next parse. */
    if (consumed && consumed <= c->in.len) {
        size_t rem = c->in.len - consumed;
        if (rem) memmove(c->in.data, c->in.data + consumed, rem);
        c->in.len = rem;
        if (rem) c->in.data[rem] = 0;
    } else if (!consumed) {
        c->in.len = 0;
    }

    if (backend) backend_destroy(backend);
    c->be_fd = -1;
    c->be_ep_done = 0;
    if (entry) cache_release(c->cache, entry);

    if (keep && active_conns < c->site->max_connections) {
        dl_set(c, now_ms() + (uint64_t)c->site->header_timeout * 1000u);
        conn_update(c);
        /* A pipelined request may already be buffered (plaintext or TLS
         * plaintext left from the previous pump): parse it now instead of
         * waiting for an EPOLLIN that may never come. Each queued response
         * returns to the epoll loop for its flush, so this is not recursive
         * per request. */
        if (c->in.len && !c->closing) {
            if (c->tls) handle_tls_progress(c, 1);
            else handle_request_bytes(c);
        }
    } else {
        conn_close(c);
    }
}

/* Completed buffered backend responses carry a full HTTP response (status
 * line + headers + body). Extract the status code and body byte count for
 * stats/request logging; fall back to 502 if the response is malformed. */
static int response_status_body(const Buffer *response, uint64_t *body_bytes) {
    const char *p = response->data;
    size_t n = response->len;
    size_t i, sep = 0;
    int status = 502;
    int have_sep = 0;

    if (n >= 12 && !memcmp(p, "HTTP/", 5)) {
        const char *sp = memchr(p, ' ', n);
        if (sp && (size_t)(sp - p) + 4 <= n &&
            sp[1] >= '0' && sp[1] <= '9' &&
            sp[2] >= '0' && sp[2] <= '9' &&
            sp[3] >= '0' && sp[3] <= '9') {
            status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
        }
    }
    for (i = 0; i + 3 < n; i++) {
        if (p[i] == '\r' && p[i + 1] == '\n' &&
            p[i + 2] == '\r' && p[i + 3] == '\n') {
            sep = i + 4;
            have_sep = 1;
            break;
        }
    }
    if (body_bytes) *body_bytes = have_sep ? (uint64_t)(n - sep) : 0;
    return status;
}

static void handle_backend_done(Conn *c) {
    if (c->backend && backend_streams(c->backend)) {
        /* Streaming backend: the body already went straight to the client
         * fd. If bytes are still pending (client socket was full), arm
         * EPOLLOUT and close once flushed — the head said Connection:
         * close, so the client learns the body ended at EOF. */
        if (backend_client_blocked(c->backend)) {
            c->ctl_status = 200;
            conn_update(c);
        } else {
            conn_close(c);
        }
        return;
    }
    const Buffer *response = backend_response(c->backend);
    if (response) {
        uint64_t body_bytes = 0;
        int resp_status = response_status_body(response, &body_bytes);
        buffer_free(&c->out);
        buffer_append(&c->out, response->data ? response->data : "",
                      response->len);
        /* Append X-Request-Id before the final blank line. The response
         * buffer ends with "\r\n\r\n"; insert our header just before it. */
        {
            const char *reqid = c->req_id[0] ? c->req_id : "-";
            size_t hdr_len = c->out.len;
            /* Find the first "\r\n\r\n" (end of headers, before body). */
            char *sep = NULL;
            for (char *p = c->out.data; p + 3 < c->out.data + c->out.len; p++) {
                if (p[0] == '\r' && p[1] == '\n' && p[2] == '\r' && p[3] == '\n') {
                    sep = p;
                    break;
                }
            }
            if (sep) {
                /* sep points at the "\r\n\r\n" that ends the last
                 * header line and the blank line. Insert the new
                 * header line after the last header's CRLF, so the
                 * result is: ...last-header CRLF, X-Request-Id line,
                 * blank line, body. */
                size_t insert_at = (size_t)(sep - c->out.data) + 2;
                char hdr[64];
                int hl = snprintf(hdr, sizeof(hdr), "X-Request-Id: %s\r\n", reqid);
                if (hl > 0) {
                    if (buffer_reserve(&c->out, (size_t)hl)) {
                        /* ignore OOM */
                    } else {
                        memmove(c->out.data + insert_at + (size_t)hl,
                                c->out.data + insert_at,
                                hdr_len - insert_at);
                        memcpy(c->out.data + insert_at, hdr, (size_t)hl);
                        c->out.len += (size_t)hl;
                    }
                }
            }
        }
        c->ctl_status = resp_status;
        c->ctl_bytes = body_bytes;
    } else {
        int status = backend_status(c->backend);
        send_error(c, status ? status : 502);
    }
    c->state = 2;
    conn_update(c);
}

/* Encrypt-queues c->out through the TLS layer. Returns 0 when fully
 * accepted, 1 when the record layer wants more epoll readiness, -1 fatal. */
static int tls_flush_out(Conn *c) {
    while (c->out.len) {
        int w = mf_tls_write(c->tls, c->out.data, c->out.len);
        if (w > 0) {
            memmove(c->out.data, c->out.data + (size_t)w,
                    c->out.len - (size_t)w);
            c->out.len -= (size_t)w;
            c->tls_out_wait_read = 0;
            continue;
        }
        if (w == 0) {
            c->tls_out_wait_read =
                mf_tls_want_read(c->tls) && !mf_tls_want_write(c->tls);
            return 1;
        }
        return -1;
    }
    c->tls_out_wait_read = 0;
    return 0;
}

/* Prepend staged interim (103) response bytes to the final response buffer.
 * Final status/bytes accounting in c->ctl_status / c->ctl_bytes is untouched. */
static void prepend_early_to_out(Conn *c) {
    size_t old_len, en;
    if (!c->early.len) return;
    en = c->early.len;
    old_len = c->out.len;
    if (buffer_reserve(&c->out, en)) {
        c->early.len = 0; /* OOM: drop interim rather than corrupt response */
        return;
    }
    if (old_len) memmove(c->out.data + en, c->out.data, old_len);
    memcpy(c->out.data, c->early.data, en);
    c->out.len = old_len + en;
    c->out.data[c->out.len] = 0;
    c->early.len = 0;
}

static void handle_write(Conn *c) {
    if (c->state == 2) prepend_early_to_out(c);
    for (;;) {
        if (c->state == 2 && c->tls && c->entry && !c->entry->data) {
            /* Large static file over TLS: sendfile is cleartext-only, so
             * stream through the record layer in bounded chunks. */
            int f = tls_flush_out(c);
            if (f < 0) {
                conn_close(c);
                return;
            }
            if (f > 0) {
                conn_update(c);
                return;
            }
            while (c->file_off < (uint64_t)c->entry->stat.size) {
                if (!c->out.len) {
                    char tmp[16384];
                    uint64_t rem = (uint64_t)c->entry->stat.size - c->file_off;
                    size_t want = rem < sizeof(tmp) ? (size_t)rem : sizeof(tmp);
                    ssize_t n = pread(c->entry->file, tmp, want,
                                      (off_t)c->file_off);
                    if (n > 0) {
                        if (buffer_append(&c->out, tmp, (size_t)n)) {
                            conn_close(c);
                            return;
                        }
                        c->file_off += (uint64_t)n;
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else {
                        conn_close(c);
                        return;
                    }
                }
                f = tls_flush_out(c);
                if (f < 0) {
                    conn_close(c);
                    return;
                }
                if (f > 0) {
                    conn_update(c);
                    return;
                }
            }
            finish_request(c);
            return;
        }
        if (c->state == 2 && !c->tls && c->entry && !c->entry->data) {
            /* Large static file: stream it with sendfile (cleartext-only). */
            ssize_t n;
            while (c->out.len) {
                ssize_t w = write(c->fd, c->out.data, c->out.len);
                if (w > 0) {
                    memmove(c->out.data, c->out.data + w, c->out.len - (size_t)w);
                    c->out.len -= (size_t)w;
                } else if (w < 0 && errno == EINTR) {
                    continue;
                } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    return;
                } else {
                    conn_close(c);
                    return;
                }
            }
            n = sendfile(c->fd, (int)c->entry->file, (off_t *)&c->file_off,
                         (size_t)(c->entry->stat.size - c->file_off));
            if (n > 0) continue;
            if (n == 0) {
                finish_request(c); /* file fully streamed (or HEAD) */
                return;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            conn_close(c);
            return;
        }
        if (c->state == 1) {
            if (c->backend && backend_streams(c->backend)) {
                /* EPOLLOUT on the client fd: a streaming backend has bytes
                 * pending for it. Drain, then re-arm interest as needed. */
                int r = backend_event(c->backend, BEV_FLUSH);
                backend_update(c); /* backend fd interest may have changed */
                if (r < 0 ||
                    (backend_finished(c->backend) &&
                     !backend_client_blocked(c->backend))) {
                    conn_close(c); /* stream done or client vanished */
                    return;
                }
                if (!backend_client_blocked(c->backend) || c->tls)
                    conn_update(c); /* re-arm interest as needed */
                return;
            }
            int r = backend_event(c->backend, BEV_WRITE);
            if (r == 1) {
                handle_backend_done(c);
                return;
            }
            if (r < 0) {
                send_error(c, backend_status(c->backend));
                return;
            }
            if (c->tls) conn_update(c);
            break; /* r == 0: socket full or handoff done; epoll drives the rest */
        }
        if (c->state == 2 && c->tls) {
            int f = tls_flush_out(c);
            if (f < 0) {
                conn_close(c);
                return;
            }
            if (f > 0) {
                conn_update(c);
                return;
            }
            finish_request(c);
            return;
        }
        /* state 2 plaintext: flush the queued response */
        while (c->out.len) {
            ssize_t w = write(c->fd, c->out.data, c->out.len);
            if (w > 0) {
                memmove(c->out.data, c->out.data + w, c->out.len - (size_t)w);
                c->out.len -= (size_t)w;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else {
                conn_close(c);
                return;
            }
        }
        finish_request(c);
        return;
    }
}

/* ---------- accept ---------- */

static int make_listener(const Address *address) {
    struct sockaddr_storage storage;
    socklen_t addrlen;
    int fd, one = 1;
    memset(&storage, 0, sizeof(storage));
    if (address->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&storage;
        a6->sin6_family = AF_INET6;
        memcpy(a6->sin6_addr.s6_addr, address->v6, 16);
        a6->sin6_port = htons(address->port);
        addrlen = sizeof(*a6);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&storage;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr.s_addr, address->v4, 4);
        a4->sin_port = htons(address->port);
        addrlen = sizeof(*a4);
    }
    fd = socket(storage.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket");
        exit(1);
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    if (bind(fd, (struct sockaddr *)&storage, addrlen)) {
        perror("bind");
        exit(1);
    }
    if (listen(fd, 511)) {
        perror("listen");
        exit(1);
    }
    return fd;
}

static void add_listener_address(const Address *address, unsigned site,
                                 int tls) {
    unsigned k;
    for (k = 0; k < listener_count; k++) {
        if (listeners[k].tls == tls &&
            address_equal(&listeners[k].address, address)) {
            listeners[k].site_mask |= (uint64_t)1 << site;
            return;
        }
    }
    if (listener_count == (sizeof(listeners) / sizeof(listeners[0]))) {
        fprintf(stderr, "too many listen addresses\n");
        exit(1);
    }
    listeners[listener_count].address = *address;
    listeners[listener_count].first_site = site;
    listeners[listener_count].default_site = site;
    listeners[listener_count].site_mask = (uint64_t)1 << site;
    listeners[listener_count].tls = tls;
    listeners[listener_count].fd = -1;
    listeners[listener_count].max_conns = 0;
    listener_count++;
}

/* Collects every distinct plaintext and TLS listen address across all sites
 * into the listeners[] table. Sites sharing a port (name vhosts) share one
 * listener; the protocol is fixed by listener type (listen vs tls_listen). */
static void build_listeners(void) {
    unsigned i, j, k;
    listener_count = 0;
    for (i = 0; i < cfg.site_count; i++)
        for (j = 0; j < cfg.sites[i].listen_count; j++)
            add_listener_address(&cfg.sites[i].listen[j], i, 0);
    for (i = 0; i < cfg.site_count; i++)
        for (j = 0; j < cfg.sites[i].tls_listen_count; j++)
            add_listener_address(&cfg.sites[i].tls_listen[j], i, 1);
    if (!listener_count) {
        fprintf(stderr, "no listen addresses configured\n");
        exit(1);
    }
    /* Pick each listener's default_server site (first marked default, else
     * the first site on the socket). */
    for (k = 0; k < listener_count; k++) {
        int found = 0;
        for (i = 0; i < cfg.site_count && !found; i++) {
            if (!(listeners[k].site_mask & ((uint64_t)1 << i))) continue;
            for (j = 0; j < cfg.sites[i].name_count; j++) {
                if (cfg.sites[i].names[j].is_default) {
                    listeners[k].default_site = i;
                    found = 1;
                    break;
                }
            }
        }
    }
}

static void addr_to_str(const struct sockaddr_storage *addr, char *out, size_t cap) {
    if (addr->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)addr;
        if (!inet_ntop(AF_INET6, &a6->sin6_addr, out, cap)) out[0] = 0;
    } else {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)addr;
        if (!inet_ntop(AF_INET, &a4->sin_addr, out, cap)) out[0] = 0;
    }
}

/* RFC 9110 §4: Host is case-insensitive. Config stores names lower-cased;
 * the request-side copy is lower-cased in dispatch_request before matching. */

/* server_name matching (Apache/nginx semantics). Exact names match the
 * lower-cased Host byte-for-byte. A "*.suffix" wildcard matches a host of
 * exactly one label + "." + suffix (RFC 6125-style: a.b.local does NOT
 * match *.local — the old "first dot at position 1" check over-matched
 * every multi-label host). An empty name is the default_server sentinel
 * and never matches a Host. Exported for runtime.c (admin CLI). */
int mf_name_matches(const SiteName *name, Slice host) {
    if (!name->name[0]) return 0;
    if (!name->is_wildcard)
        return host.n == strlen(name->name) &&
               !memcmp(host.p, name->name, host.n);
    {
        size_t suffix_len = strlen(name->name + 2);
        const char *dot;
        if (host.n < 2) return 0;
        dot = memchr(host.p, '.', host.n);
        if (!dot || dot == host.p) return 0; /* need one leading label */
        if (memchr(dot + 1, '.',
                   (size_t)(host.p + host.n - dot - 1)))
            return 0; /* exactly one dot in the whole host */
        if ((size_t)(host.p + host.n - dot - 1) != suffix_len) return 0;
        return !memcmp(dot + 1, name->name + 2, suffix_len);
    }
}

/* 1 when any server_name on the site matches the Host header. */
static int site_matches_host(const Site *site, Slice host) {
    unsigned k;
    for (k = 0; k < site->name_count; k++)
        if (mf_name_matches(&site->names[k], host)) return 1;
    return 0;
}

/* Picks the server block for a request on a listener (Apache/nginx
 * semantics), with strict precedence: exact server_name beats wildcard,
 * then on TLS the SNI-selected/preferred site, then default_server, then
 * the first block on the socket. Only sites bound to this listener (same
 * protocol and address) participate. */
static const Site *pick_site(const Listener *listener, Slice host,
                             const Site *prefer) {
    const Site *fallback = NULL, *first = NULL;
    const Site *exact = NULL, *wild = NULL;
    unsigned i;
    for (i = 0; i < cfg.site_count; i++) {
        const Site *site = &cfg.sites[i];
        unsigned k;
        if (!(listener->site_mask & ((uint64_t)1 << i))) continue;
        if (!first) first = site;
        if (!exact) {
            for (k = 0; k < site->name_count; k++)
                if (!site->names[k].is_wildcard &&
                    mf_name_matches(&site->names[k], host)) {
                    exact = site;
                    break;
                }
        }
        if (!wild) {
            for (k = 0; k < site->name_count; k++)
                if (site->names[k].is_wildcard &&
                    mf_name_matches(&site->names[k], host)) {
                    wild = site;
                    break;
                }
        }
        if (!fallback) {
            for (k = 0; k < site->name_count; k++)
                if (site->names[k].is_default) { fallback = site; break; }
        }
    }
    if (exact) return exact;
    if (wild) return wild;
    if (listener->tls && prefer) {
        unsigned idx = (unsigned)(prefer - cfg.sites);
        if (idx < cfg.site_count &&
            (listener->site_mask & ((uint64_t)1 << idx)))
            return prefer;
    }
    if (fallback) return fallback;
    if (first) return first;
    return NULL; /* no site on this address: should not happen */
}

/* strict_host check: when the resolved site is strict and the Host matched
 * no server_name on it, answer 421 (RFC 9110 §7.8 Misdirected Request).
 * An absent Host (HTTP/1.0 without the header) is not misdirected — it
 * routes to the port's default site instead of being rejected. */
static int site_rejects_host(const Site *site, Slice host) {
    if (!site->strict_host) return 0;
    if (!host.n) return 0;
    return !site_matches_host(site, host);
}

static void accept_connections(int listener_index) {
    Listener *ln = &listeners[listener_index];
    int listen_fd = ln->fd;
    for (;;) {
        struct sockaddr_storage addr;
        socklen_t len = sizeof(addr);
        int fd = accept4(listen_fd, (struct sockaddr *)&addr, &len,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        Conn *c;
        int one = 1;
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            break; /* EAGAIN, EMFILE, ENFILE, ENOBUFS */
        }
        if (active_conns >= ln->max_conns) {
            close(fd);
            continue;
        }
        c = calloc(1, sizeof(Conn));
        if (!c) {
            close(fd);
            continue;
        }
        c->fd = fd;
        c->state = 0;
        c->be_fd = -1;
        c->ctl_slot = UINT32_MAX;
        c->listener = listener_index;
        c->client_io.ctx = c;
        c->client_io.write = client_write_cb;
        c->client_io.read = client_read_cb;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        addr_to_str((struct sockaddr_storage *)&addr, c->client, sizeof(c->client));
        /* Site resolution is finalized after the TLS handshake (SNI) and
         * Host header; start on the listener's default site. */
        {
            unsigned initial = ln->tls ? ln->default_site : ln->first_site;
            c->site = &cfg.sites[initial];
            c->cache = &caches[initial];
        }
        c->is_h2 = 0;
        c->h2 = NULL;
        if (ln->tls) {
            if (!tls_ctx) {
                free(c);
                close(fd);
                continue;
            }
            c->tls = mf_tls_conn_create(tls_ctx, fd, ln->site_mask,
                                        (int)ln->default_site);
            if (!c->tls) {
                free(c);
                close(fd);
                continue;
            }
        }
        c->ctl_slot = mf_conn_add((uint32_t)fd,
                                  (unsigned)(c->site - cfg.sites), now_ms());
        if (c->ctl_slot != UINT32_MAX) mf_conn_set_client(c->ctl_slot, c->client);
        active_conns++;
        dl_set(c, now_ms() + (uint64_t)c->site->header_timeout * 1000u);
        if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &(struct epoll_event){
                .events = EPOLLIN | EPOLLERR | EPOLLHUP, .data.ptr = c})) {
            conn_close(c);
            continue;
        }
        c->ep_ctl_done = 1;
        /* Serve immediately when bytes are already waiting. */
        if (c->tls) handle_tls_progress(c, 1);
        else handle_request_bytes(c);
    }
}

/* ---------- worker loop ---------- */

static void on_signal(int sig) {
    (void)sig;
    stopping = 1;
}

/* Drives the backend socket from an epoll event batch. */
static void handle_backend_events(Conn *c, uint32_t evts) {
    int r;
    if (evts & EPOLLOUT) {
        r = backend_event(c->backend, BEV_WRITE);
        if (r == 1) { handle_backend_done(c); return; }
        if (r < 0) { send_error(c, backend_status(c->backend)); return; }
    }
    if (evts & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
        r = backend_event(c->backend, BEV_READ);
        if (r == 1) { handle_backend_done(c); return; }
        if (r < 0) { send_error(c, backend_status(c->backend)); return; }
    }
    if (c->state == 1 && c->backend && !c->closing) {
        /* A streaming backend may have become blocked on a full client
         * socket: re-arm EPOLLOUT/EPOLLIN interest on the client fd. */
        if (c->tls || backend_client_blocked(c->backend) != c->watch_out)
            conn_update(c);
        /* Keep the backend-phase deadline alive while the backend is
         * making progress (idle-window semantics, refreshed at most once
         * per half-window per connection). */
        if (c->deadline &&
            (int64_t)c->deadline - (int64_t)now_ms() <=
                (int64_t)c->site->backend_timeout * 500)
            dl_set(c, now_ms() + (uint64_t)c->site->backend_timeout * 1000);
    }
    backend_update(c); /* interest levels may have changed */
}

static void worker_loop(void) {
    struct epoll_event events[128];
    unsigned li;
    if (tls_ctx && mf_tls_context_reseed(tls_ctx)) {
        fprintf(stderr, "tls: worker reseed failed\n");
        exit(1);
    }
    ep_fd = epoll_create1(EPOLL_CLOEXEC);
    if (ep_fd < 0) {
        perror("epoll_create1");
        exit(1);
    }
    mf_ctl_register_worker(mf_ctl, getpid());
    /* Admin control socket: the listener fd was bound once in main()
     * before fork; each worker runs its own epoll thread on it, so the
     * worker's data-plane tag scheme stays untouched. */
    if (admin_fd >= 0) mf_admin_thread_start();
    build_listeners();
    for (li = 0; li < listener_count; li++) {
        listeners[li].fd = make_listener(&listeners[li].address);
        listeners[li].max_conns = cfg.max_connections;
        {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN;
            ev.data.ptr = (void *)((uintptr_t)((listeners[li].fd << 8) | 2));
#ifdef EPOLLEXCLUSIVE
            ev.events |= EPOLLEXCLUSIVE;
#endif
            if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, listeners[li].fd, &ev)) {
#ifdef EPOLLEXCLUSIVE
                ev.events &= ~(unsigned)EPOLLEXCLUSIVE;
                if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, listeners[li].fd, &ev)) {
                    perror("epoll_ctl listen");
                    exit(1);
                }
#else
                perror("epoll_ctl listen");
                exit(1);
#endif
            }
        }
    }
    caches = calloc(cfg.site_count, sizeof(Cache));
    if (!caches) {
        fprintf(stderr, "cache allocation failed\n");
        exit(1);
    }
    {
        unsigned s;
        for (s = 0; s < cfg.site_count; s++)
            if (cache_init(&caches[s], &cfg.sites[s])) {
                fprintf(stderr, "cache allocation failed\n");
                exit(1);
            }
    }
    {
        struct sockaddr_storage addr;
        socklen_t len = sizeof(addr);
        if (!getsockname(listeners[0].fd, (struct sockaddr *)&addr, &len) &&
            addr.ss_family == AF_INET) {
            actual_port = ntohs(((struct sockaddr_in *)&addr)->sin_port);
        } else {
            actual_port = listeners[0].address.port;
        }
    }

    while (!stopping) {
        int timeout = -1;
        int n, i;
        /* Zero-downtime config reload: pick up config path/generation
         * published in the SHM control block by the admin `reload`
         * command. Each process swaps its own cfg copy and re-points
         * its live connections' Site and Cache pointers (same site
         * index). */
        if (mf_ctl && mf_ctl->config_gen != cfg_reload_gen_seen) {
            char err[256];
            cfg_reload_gen_seen = mf_ctl->config_gen;
            if (mf_ctl->config_path[0]) {
                if (mf_cfg_reload(mf_ctl->config_path, err, sizeof(err))) {
                    mf_log(MF_LOG_ERROR, "reload: %s", err);
                }
            }
        }
        if (dl_head) {
            int64_t ms = (int64_t)dl_head->deadline - (int64_t)now_ms();
            timeout = ms > 0 ? (int)(ms > 60000 ? 60000 : ms) : 0;
        }
        n = epoll_wait(ep_fd, events, (int)(sizeof(events) / sizeof(events[0])),
                       timeout);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        dl_sweep();
        for (i = 0; i < n; i++) {
            if (events[i].data.ptr && ((uintptr_t)events[i].data.ptr & 2)) {
                /* Listener socket event: data.ptr is (fd << 8) | 2. The
                 * shifted fd keeps small fd values away from any pointer
                 * range, and bit 1 distinguishes them from the backend
                 * tag (Conn* | 1) and plain client pointers. */
                unsigned j;
                int lfd = (int)((uintptr_t)events[i].data.ptr >> 8);
                for (j = 0; j < listener_count; j++)
                    if (listeners[j].fd == lfd) {
                        accept_connections((int)j);
                        break;
                    }
                continue;
            }
            {
                uintptr_t tag = (uintptr_t)events[i].data.ptr;
                Conn *c = (Conn *)(tag & ~(uintptr_t)1);
                if (c->closing) continue;
                if (tag & 1u) {
                    /* Backend socket event. Ignored once the request has
                     * moved on (state != 1/3) or the conn is closing. */
                    if (c->state == 1 && c->backend) {
                        handle_backend_events(c, events[i].events);
                    } else if (c->state == 3 && c->ws) {
                        int ev = 0;
                        uint32_t be = events[i].events;
                        if (be & EPOLLIN) ev |= WS_EV_READ;
                        if (be & EPOLLHUP) ev |= WS_EV_READ;
                        if (be & EPOLLOUT) ev |= WS_EV_WRITE;
                        if (be & EPOLLERR) ev |= WS_EV_ERROR;
                        if (ws_event(c->ws, ev)) {
                            /* Handshake failed before any 101 bytes reached
                             * the client (e.g. backend refused / connect
                             * error): answer 502 like any other route. Once
                             * 101 started, only a silent close is possible. */
                            if (!ws_ready(c->ws) && !ws_head_started(c->ws)) {
                                ws_destroy(c->ws);
                                c->ws = NULL;
                                c->be_fd = -1;
                                c->be_ep_done = 0;
                                send_error(c, 502);
                                continue;
                            }
                            conn_close(c);
                            continue;
                        }
                        if (ws_ready(c->ws) && c->deadline) dl_clear(c);
                        ws_update(c);
                        conn_update(c);
                    }
                    continue;
                }
                if (c->state == 3 && c->ws) {
                    int r = 0;
                    uint32_t ce = events[i].events;
                    if (ce & EPOLLERR) {
                        conn_close(c);
                        continue;
                    }
                    if (c->tls) {
                        if (ce & EPOLLIN) {
                            if (tls_feed_and_decrypt(c)) {
                                conn_close(c);
                                continue;
                            }
                        } else if (ce & EPOLLOUT) {
                            if (tls_decrypt_pending(c)) {
                                conn_close(c);
                                continue;
                            }
                        }
                    }
                    if ((ce & EPOLLIN) || (c->tls && c->in.len))
                        r = ws_client_read(c->ws);
                    if (!r && ((ce & EPOLLOUT) ||
                               (c->tls && (ce & EPOLLIN) &&
                                ws_wants_client_write(c->ws))))
                        r = ws_client_writable(c->ws);
                    if (!r && (ce & EPOLLHUP)) r = -1;
                    if (r) {
                        conn_close(c);
                        continue;
                    }
                    ws_update(c);
                    conn_update(c);
                    continue;
                }
                if (events[i].events & (EPOLLERR | EPOLLHUP)) {
                    if (c->state == 2 && c->out.len) handle_write(c);
                    else { conn_close(c); continue; }
                    if (c->closing) continue;
                }
                if (events[i].events & EPOLLIN) {
                    if (c->state == 0) {
                        if (c->tls) handle_tls_progress(c, 1);
                        else handle_request_bytes(c);
                    } else if (c->tls && c->state == 1) {
                        if (tls_feed_and_decrypt(c)) {
                            conn_close(c);
                            continue;
                        }
                        if (c->backend && backend_streams(c->backend) &&
                            backend_client_blocked(c->backend))
                            handle_write(c);
                        else
                            conn_update(c);
                    } else if (c->tls && c->state == 2) {
                        if (tls_feed_and_decrypt(c)) {
                            conn_close(c);
                            continue;
                        }
                        c->tls_out_wait_read = 0;
                        handle_write(c);
                    }
                    if (c->closing) continue;
                }
                if (events[i].events & EPOLLOUT) {
                    if (c->state == 0 && c->tls) {
                        handle_tls_progress(c, 0);
                    } else {
                        if (c->tls && (c->state == 1 || c->state == 2)) {
                            if (tls_decrypt_pending(c)) {
                                conn_close(c);
                                continue;
                            }
                        }
                        handle_write(c);
                    }
                }
            }
        }
        reap_closed();
    }
    reap_closed();
    {
        unsigned s;
        for (s = 0; s < cfg.site_count; s++) cache_destroy(&caches[s]);
    }
    free(caches);
    {
        unsigned l;
        for (l = 0; l < listener_count; l++) close(listeners[l].fd);
    }
    if (tls_ctx) {
        mf_tls_context_destroy(tls_ctx);
        tls_ctx = NULL;
        tls_cap = NULL;
    }
    if (admin_fd >= 0) { close(admin_fd); admin_fd = -1; }
    /* Only the original master unlinks the shared listener path on graceful
     * exit, so children exiting earlier never cut off the remaining workers. */
    if (server_main_pid && getpid() == server_main_pid && admin_socket_path[0])
        unlink(admin_socket_path);
    close(ep_fd);
}

/* ---------- zero-downtime config reload ----------
 *
 * `reload [path]` re-parses the config file and swaps the global Config.
 * Scope (kept deliberately narrow so the swap is safe):
 *   - site count must not change (site indices are the identity of live
 *     connections and per-site control/stats slots);
 *   - the listener set (listen + tls_listen addresses) must not change
 *     (listener fds are bound at startup);
 *   - per-site cache policy (cache_bytes/file_max/entries/revalidate,
 *     max_header/max_body) and timing knobs (header_timeout,
 *     backend_timeout) must not change (cache instances and in-flight
 *     deadlines depend on them);
 *   - global workers/max_connections and the admin socket config must
 *     not change (worker count is fixed at fork; the admin listener
 *     is already bound).
 * Everything else per-site (root, index, server_name list, strict_host,
 * routes, TLS policy, HTTP/2 settings, early_hints, redirect URL,
 * log_level/log_format) may change and takes effect immediately.
 * Live connections keep their site index; their Site and Cache
 * pointers are re-derived from that index against the current
 * cfg.sites. The struct swap copies into the same cfg.sites storage,
 * so the pointers stay valid and now alias the new Site objects.
 */

/* Structural fields a reload may not change. Returns 1 if a and b are
 * structurally equal (listeners + cache policy + timing + TLS policy,
 * i.e. everything live connections depend on). */
static int site_reload_safe(const Site *a, const Site *b) {
    unsigned i;
    if (a->listen_count != b->listen_count) return 0;
    for (i = 0; i < a->listen_count; i++)
        if (!address_equal(&a->listen[i], &b->listen[i])) return 0;
    if (a->tls_listen_count != b->tls_listen_count) return 0;
    for (i = 0; i < a->tls_listen_count; i++)
        if (!address_equal(&a->tls_listen[i], &b->tls_listen[i])) return 0;
    if (a->cache_bytes != b->cache_bytes ||
        a->cache_file_max != b->cache_file_max ||
        a->cache_entries != b->cache_entries ||
        a->cache_revalidate != b->cache_revalidate ||
        a->max_header != b->max_header ||
        a->max_body != b->max_body ||
        a->header_timeout != b->header_timeout ||
        a->backend_timeout != b->backend_timeout)
        return 0;
    /* TLS policy (contexts are built at startup). */
    if (a->tls_min_minor != b->tls_min_minor ||
        a->tls_tickets != b->tls_tickets ||
        strcmp(a->tls_alpn, b->tls_alpn) ||
        strcmp(a->tls_crl, b->tls_crl) ||
        strcmp(a->tls_ocsp_staple, b->tls_ocsp_staple) ||
        strcmp(a->tls_cert, b->tls_cert) ||
        strcmp(a->tls_key, b->tls_key) ||
        strcmp(a->tls_cert_pq, b->tls_cert_pq) ||
        strcmp(a->tls_key_pq, b->tls_key_pq))
        return 0;
    return 1;
}

int mf_cfg_reload(const char *path, char *err, size_t err_len) {
    Config nc;
    char e[256];
    unsigned i;
    Site *old_base = cfg.sites;
    unsigned old_count = cfg.site_count;

    /* config_load expects a pre-defaulted Config (as in main). */
    config_defaults(&nc);
    if (config_load(path, &nc, e, sizeof(e))) {
        snprintf(err, err_len, "config error: %s", e);
        return -1;
    }
    if (nc.site_count != old_count) {
        snprintf(err, err_len,
                 "reload: site count changed (%u -> %u); restart required",
                 old_count, nc.site_count);
        return -1;
    }
    if ((nc.workers ? nc.workers : 1) != cfg.workers ||
        (nc.max_connections ? nc.max_connections : 10000) != cfg.max_connections ||
        nc.admin_listen != cfg.admin_listen ||
        strcmp(nc.admin_path, cfg.admin_path)) {
        snprintf(err, err_len,
                 "reload: global workers/max_connections/admin config changed; restart required");
        return -1;
    }
    for (i = 0; i < nc.site_count; i++) {
        if (!site_reload_safe(&cfg.sites[i], &nc.sites[i])) {
            snprintf(err, err_len,
                     "reload: site %u listener/cache/TLS policy changed; restart required", i);
            return -1;
        }
    }
    /* Re-validate the live Site* pointers: keep each connection's
     * site index (identity preserved) and re-derive the pointers
     * against the current cfg.sites. (Site count is unchanged, so
     * every live index is still valid.) */
    for (Conn *c = dl_head; c; c = c->dl_next) {
        if (c->site && c->site >= old_base &&
            c->site < old_base + old_count) {
            unsigned idx = (unsigned)(c->site - old_base);
            c->site = &cfg.sites[idx];
            c->cache = &caches[idx];
        }
    }
    /* Atomic swap: the struct copy lands in the same cfg.sites storage,
     * so pointers taken above stay valid and alias the new Site
     * objects. */
    cfg = nc;
    return 0;
}

const char *mf_config_path(void) {
    return g_cfg_path[0] ? g_cfg_path : NULL;
}

/* ---------- main ---------- */

static void install_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* no SA_RESTART: epoll_wait must see EINTR */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    /* Admin `quit` signal: graceful stop, same as SIGTERM. */
    sigaction(SIGUSR1, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

static void default_config_path(char *out, size_t cap) {
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    char *slash;
    if (n <= 0) {
        snprintf(out, cap, "webserver.conf");
        return;
    }
    out[n] = 0;
    slash = strrchr(out, '/');
    if (slash) snprintf(slash + 1, (size_t)(out + n - slash), "webserver.conf");
    else snprintf(out, cap, "webserver.conf");
}

/* CLI control verbs (the `webserver list|pause|...` shell experience).
 * Anything else that is not an existing readable file still falls through
 * to server mode, so a config file named like a verb keeps working. */
static int is_admin_verb(const char *s) {
    static const char *verbs[] = {
        "ping", "list", "status", "stats", "conns",
        "pause", "resume", "enable", "drain", "undrain", "quit", "help",
        "log_level", "log_format", "reload",
        NULL
    };
    int i;
    for (i = 0; verbs[i]; i++)
        if (!strcmp(s, verbs[i])) return 1;
    return 0;
}

/* Client mode: send one command line to the admin socket, print the
 * reply. Returns the process exit code. */
static int admin_client_mode(int argc, char **argv) {
    char line[512];
    Buffer reply = {0};
    const char *path = mf_admin_socket_path();
    int n = snprintf(line, sizeof(line), "%s", argv[1]);
    if (argc > 2) {
        if ((size_t)n + 1 + strlen(argv[2]) < sizeof(line) - 1) {
            line[n++] = ' ';
            memcpy(line + n, argv[2], strlen(argv[2]) + 1);
        }
    }
    strncat(line, "\n", sizeof(line) - strlen(line) - 1);
    if (mf_admin_request(path, line, &reply)) {
        int e = errno;
        fprintf(stderr, "webserver: cannot connect to admin socket '%s': %s%s\n",
                path, strerror(e),
                e == ECONNREFUSED ? " (no server listening; stale socket file)" : "");
        fprintf(stderr, "hint: pass --admin <socket> or set MFWS_ADMIN=<socket> "
                        "matching the server's admin_listen (see startup log "
                        "'admin control socket: ...')\n");
        return 1;
    }
    if (reply.len) {
        if (write(STDOUT_FILENO, reply.data, reply.len) < 0) { /* ignore */ }
    }
    /* ERR replies (bad site, unknown command, ...) exit nonzero so
     * scripts can branch on the verb's success. Sample before free:
     * buffer_free() zeroes the struct. */
    {
        int failed = reply.len >= 3 && !strncmp(reply.data, "ERR", 3);
        buffer_free(&reply);
        return failed;
    }
}

/* Builds the shared TLS context before fork: per-site cert/key material,
 * context-wide floors and explicit fail-closed capability checks. */
static int setup_tls(void) {
    unsigned i, j;
    int first = -1, all13 = 1, all_tickets = 1;
    char err[256];
    char crl_paths[MF_MAX_SITES][MF_PATH_LEN];
    unsigned crl_count = 0;

    for (i = 0; i < cfg.site_count; i++) {
        Site *s = &cfg.sites[i];
        if (!s->tls_listen_count) continue;
        if (first < 0) first = (int)i;
        if (s->tls_min_minor != 3) all13 = 0;
        if (!s->tls_tickets) all_tickets = 0;
    }
    if (first < 0) return 0;

    if (!mf_tls_context_create(&tls_ctx, &tls_cap) || !tls_ctx) {
        fprintf(stderr, "tls: backend initialisation failed\n");
        return -1;
    }
    if (mf_tls_context_set_min_version(tls_ctx, 1, all13 ? 3 : 2) != 0) {
        fprintf(stderr, "tls: backend refused tls_min_version\n");
        goto fail;
    }
    err[0] = 0;
    if (mf_tls_context_set_alpn(tls_ctx, cfg.sites[first].tls_alpn,
                                err, sizeof(err)) != 0) {
        fprintf(stderr, "tls: tls_alpn: %s\n", err);
        goto fail;
    }
    if (mf_tls_context_set_tickets(tls_ctx, all_tickets) != 0) {
        fprintf(stderr, "tls: session tickets requested but unavailable\n");
        goto fail;
    }
    for (i = 0; i < cfg.site_count; i++) {
        Site *s = &cfg.sites[i];
        if (!s->tls_listen_count) continue;
        if ((s->tls_cert_pq[0] || s->tls_key_pq[0]) &&
            (!tls_cap || !tls_cap->mldsa)) {
            int line = s->tls_cert_pq[0] ? s->tls_cert_pq_line
                                         : s->tls_key_pq_line;
            if (!line) line = s->tls_listen_line[0];
            fprintf(stderr,
                    "tls: site %u (config line %d): tls_cert_pq/tls_key_pq "
                    "(ML-DSA) are not supported by %s %s\n",
                    i, line,
                    (tls_cap && tls_cap->name) ? tls_cap->name : "backend",
                    (tls_cap && tls_cap->version) ? tls_cap->version : "?");
            goto fail;
        }
        {
            MfTlsCertSource src;
            memset(&src, 0, sizeof(src));
            src.site_index = i;
            snprintf(src.cert_path, sizeof(src.cert_path), "%s", s->tls_cert);
            snprintf(src.key_path, sizeof(src.key_path), "%s", s->tls_key);
            snprintf(src.pq_cert_path, sizeof(src.pq_cert_path), "%s",
                     s->tls_cert_pq);
            snprintf(src.pq_key_path, sizeof(src.pq_key_path), "%s",
                     s->tls_key_pq);
            for (j = 0; j < s->name_count && j < MF_MAX_NAMES; j++) {
                src.names[j] = s->names[j];
                if (s->names[j].is_default) src.is_default = 1;
            }
            src.name_count = s->name_count < MF_MAX_NAMES
                                 ? s->name_count : MF_MAX_NAMES;
            src.min_major = 1;
            src.min_minor = s->tls_min_minor;
            err[0] = 0;
            if (mf_tls_context_add_cert(tls_ctx, &src, err, sizeof(err))) {
                fprintf(stderr, "tls: site %u: %s\n", i, err);
                goto fail;
            }
        }
        if (s->tls_crl[0]) {
            int seen = 0;
            for (j = 0; j < crl_count; j++) {
                if (!strcmp(crl_paths[j], s->tls_crl)) {
                    seen = 1;
                    break;
                }
            }
            if (!seen) {
                err[0] = 0;
                if (mf_tls_context_add_crl(tls_ctx, s->tls_crl,
                                           err, sizeof(err))) {
                    fprintf(stderr, "tls: site %u: %s\n", i, err);
                    goto fail;
                }
                if (crl_count < MF_MAX_SITES) {
                    snprintf(crl_paths[crl_count], sizeof(crl_paths[0]),
                             "%s", s->tls_crl);
                    crl_count++;
                }
            }
        }
        if (s->tls_ocsp_staple[0]) {
            err[0] = 0;
            if (mf_tls_context_add_ocsp(tls_ctx, s->tls_ocsp_staple,
                                        err, sizeof(err))) {
                fprintf(stderr, "tls: site %u tls_ocsp_staple: %s\n",
                        i, err);
                goto fail;
            }
        }
    }
    err[0] = 0;
    if (mf_tls_context_finalize(tls_ctx, err, sizeof(err))) {
        fprintf(stderr, "tls: %s\n", err);
        goto fail;
    }
    fprintf(stderr, "tls: %s %s (TLS 1.2-1.3, tickets=%d, ocsp=%d, crl=%d, "
            "pq_kex=%d, pq_auth=%d)\n",
            (tls_cap && tls_cap->name) ? tls_cap->name : "backend",
            (tls_cap && tls_cap->version) ? tls_cap->version : "?",
            tls_cap ? tls_cap->tickets : 0,
            tls_cap ? tls_cap->ocsp_stapling : 0,
            tls_cap ? tls_cap->crl : 0,
            tls_cap ? tls_cap->mlkem : 0,
            tls_cap ? tls_cap->mldsa : 0);
    return 0;

fail:
    if (tls_ctx) {
        mf_tls_context_destroy(tls_ctx);
        tls_ctx = NULL;
        tls_cap = NULL;
    }
    return -1;
}

int main(int argc, char **argv) {
    char err[256];
    char conf_path[MF_PATH_LEN];
    const char *conf = NULL;
    unsigned i;

    config_defaults(&cfg);
    /* Explicit target socket option: webserver --admin <socket> <verb> [arg]
     * (or -a). Overrides MFWS_ADMIN and avoids needing an env var or guessing
     * among multiple running instances. */
    if (argc > 1 && (!strcmp(argv[1], "--admin") || !strcmp(argv[1], "-a"))) {
        if (argc < 4 || !is_admin_verb(argv[3])) {
            fprintf(stderr, "usage: %s --admin <socket> <command> [arg]\n",
                    argv[0]);
            return 2;
        }
        if (setenv("MFWS_ADMIN", argv[2], 1)) {
            perror("setenv");
            return 1;
        }
        return admin_client_mode(argc - 2, argv + 2);
    }
    if (argc > 1 && is_admin_verb(argv[1]) && access(argv[1], R_OK) != 0)
        return admin_client_mode(argc, argv);
    if (argc > 1) {
        conf = argv[1];
    } else if (access("webserver.conf", R_OK) == 0) {
        conf = "webserver.conf";
    } else {
        default_config_path(conf_path, sizeof(conf_path));
        if (access(conf_path, R_OK) == 0) conf = conf_path;
    }
    if (conf) snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", conf);
    if (conf && config_load(conf, &cfg, err, sizeof(err))) {
        fprintf(stderr, "config error: %s\n", err);
        return 1;
    }
    if (!cfg.workers) cfg.workers = 1;
    if (!cfg.max_connections) cfg.max_connections = 10000;

    /* Initialize logging from config defaults (site 0 = implicit/global). */
    {
        MfLogLevel lvl = (MfLogLevel)cfg.sites[0].log_level;
        MfLogFormat fmt = (MfLogFormat)cfg.sites[0].log_format;
        mf_log_init(lvl, fmt, 1); /* to_stderr */
    }

    mf_log(MF_LOG_INFO, "minnow/%s starting: workers=%u max_connections=%u",
           MF_VERSION, cfg.workers, cfg.max_connections);

    if (setup_tls()) return 1;

    /* The listener table is built here (build_listeners); sockets are
     * still created later in the worker loop. */
    build_listeners();

    /* Log each listener. */
    for (i = 0; i < listener_count; i++) {
        char addr[64];
        const Listener *l = &listeners[i];
        if (l->address.is_unix) {
            snprintf(addr, sizeof(addr), "unix:%s", l->address.path);
        } else if (l->address.ipv6) {
            char ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, l->address.v6, ip, sizeof(ip));
            snprintf(addr, sizeof(addr), "[%s]:%u", ip, l->address.port);
        } else {
            char ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, l->address.v4, ip, sizeof(ip));
            snprintf(addr, sizeof(addr), "%s:%u", ip, l->address.port);
        }
        mf_log(MF_LOG_INFO, "listening on %s (tls=%d)", addr, l->tls);
    }
    if (cfg.admin_listen) {
        mf_log(MF_LOG_INFO, "admin control socket: %s",
               cfg.admin_path[0] ? cfg.admin_path :
                                   mf_admin_socket_path());
    }

    install_signals();
    /* Runtime control plane: SHM block + admin socket, created once and
     * inherited by every worker. Failure is non-fatal: the server runs
     * without runtime control. */
    mf_ctl_init();
    server_main_pid = getpid();
    if (cfg.admin_listen) {
        admin_fd = mf_admin_listen(cfg.admin_path[0] ? cfg.admin_path : NULL);
        if (admin_fd >= 0) {
            const char *ap = cfg.admin_path[0] ? cfg.admin_path
                                               : mf_admin_socket_path();
            snprintf(admin_socket_path, sizeof(admin_socket_path), "%s", ap);
        }
    }
    for (i = 1; i < cfg.workers; i++) {
        pid_t pid = fork();
        if (pid == 0) break;
        if (pid < 0) break; /* run single-worker */
    }
    worker_loop();
    return 0;
}




