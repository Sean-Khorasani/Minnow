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
#include "deflate.h"
#include "gateway.h"
#include "http.h"
#include "http2.h"
#include "http3.h"
#include "logging.h"
#include "pool.h"
#include "quic.h"
#include "quic_recovery.h"
#include "slab.h"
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
#include <strings.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <grp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <pwd.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#ifdef __linux__
#include <netinet/udp.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/random.h>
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
    char local_addr[64];    /* cached bound local address string */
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
static int g_drop_user_set, g_drop_group_set;
static unsigned long g_drop_uid, g_drop_gid;
static char g_drop_user_name[MF_NAME_LEN];
static char g_chroot_dir[MF_PATH_LEN];
static int spare_fd = -1; /* reserve fd used to drain accept queue on EMFILE */

/* Configuration reload runs in each worker's data thread while the admin
 * command thread may read config for status/list commands. */
static pthread_mutex_t g_cfg_mutex;
static pthread_once_t g_cfg_mutex_once = PTHREAD_ONCE_INIT;
static void cfg_mutex_init(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_cfg_mutex, &a);
    pthread_mutexattr_destroy(&a);
}
void mf_cfg_lock(void) {
    pthread_once(&g_cfg_mutex_once, cfg_mutex_init);
    pthread_mutex_lock(&g_cfg_mutex);
}
void mf_cfg_unlock(void) {
    pthread_mutex_unlock(&g_cfg_mutex);
}

/* ---------- time ---------- */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static uint64_t now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)(ts.tv_nsec / 1000);
}

/* ---------- deadline-sorted connection list (singly linked) ---------- */

typedef struct Conn Conn;
typedef struct H2Session H2Session;
typedef struct H2Stream H2Stream;
struct Conn {
    int fd;
    Buffer in;            /* client bytes not yet parsed */
    size_t parsed;        /* bytes of in consumed by the parser */
    Buffer out;           /* bytes queued for the client */
    HttpRequest req;
    char path[MF_PATH_LEN]; /* decoded, traversal-checked request path */
    char client[48];
    char local_addr[64];  /* local listener address (ip:port) */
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
    H2Session *h2s;          /* HTTP/2 stream session (when is_h2) */
    Conn *h2_parent;        /* parent HTTP/2 connection for per-stream request ctx */
    H2Stream *h2_stream;     /* HTTP/2 stream owned by this request ctx */
    int listener;           /* index into listeners[]; -1 until accept */
    int be_fd;             /* backend socket; -1 when none */
    int be_ep_done;        /* be_fd registered with epoll? */
    uint64_t file_off;     /* file offset for streamed entries */
    uint64_t file_rem;     /* file body octets still to stream */
    const unsigned char *mem_body; /* zero-copy cached body for writev */
    size_t mem_body_len;
    size_t mem_body_off;
    /* Per-connection fast static response template (plaintext keep-alive). */
    int fast_valid;
    int fast_sending;
    int tcp_corked;         /* plaintext response currently TCP_CORK'd */
    size_t fast_send_off;
    size_t fast_len;
    size_t fast_reqid_off;
    size_t fast_date_off;
    const CacheEntry *fast_entry;
    const unsigned char *fast_data;
    size_t fast_size;
    uint64_t fast_path_hash;
    const Site *fast_site;
    char fast_etag[48];
    char fast_api_key_id[MF_GW_NAME_LEN]; /* identity baked into gw template */
    CacheEntry *cache_hint; /* last live static entry (not pinned) */
    int sent_100_continue; /* interim 100 Continue already sent for request */
    int awaiting_request; /* idle keep-alive: next byte arms header_timeout */
    int body_deadline_armed; /* body_timeout armed once headers are complete */
    uint64_t deadline;      /* ms, 0 = none */
    Conn *dl_next;
    Conn *dl_prev;
    int state; /* 0 = request, 1 = backend, 2 = sending */
    uint32_t ctl_slot;    /* connection-table row in the SHM block, UINT32_MAX = none */
    uint32_t ctl_state_synced;   /* last state written to the SHM row */
    uint64_t ctl_deadline_synced;/* last deadline written to the SHM row */
    int ctl_status;        /* HTTP status of the request being answered
                            * (0 = none); counted once into the SHM stats */
    uint64_t ctl_bytes;    /* response body bytes of that request */
    int ep_ctl_done;
    uint32_t ep_events;     /* last registered client epoll event mask */
    int write_active;       /* inline write pump recursion guard */
    int watch_out;          /* client fd has EPOLLOUT interest (state 1)? */
    int closing;
    int fake;               /* stack Conn used by HTTP/3 static bridge */
    char req_id[17];        /* unique request ID, empty until assigned */
    uint64_t req_start_us;  /* monotonic start of request for log latency */
    Buffer early;           /* interim 1xx responses to flush before final */
    char api_key_id[MF_GW_NAME_LEN]; /* matched gateway API key identity */
    Buffer gw_req_headers;  /* transformed header block for upstream */
    int gw_req_headers_active;
    int gw_resp_filtered;   /* response transform applied for this request */
};

static MfGateway g_gateway;

static MfSlab g_conn_slab;
static int g_conn_slab_ready;

static Conn *conn_alloc(void) {
    Conn *c;
    if (!g_conn_slab_ready) {
        if (mf_slab_init(&g_conn_slab, sizeof(Conn), 64, 32) != 0) return NULL;
        g_conn_slab_ready = 1;
    }
    c = mf_slab_alloc(&g_conn_slab);
    if (c) memset(c, 0, sizeof(*c));
    return c;
}

static void conn_free(Conn *c) {
    if (!c) return;
    if (g_conn_slab_ready) mf_slab_free(&g_conn_slab, c);
    else free(c);
}

static Conn *dl_head, *dl_tail;
/* Connections closed during the current epoll batch. epoll_wait can return
 * events for both the client fd and the backend fd of the same connection;
 * the Conn must stay readable (with closing=1) until every event in the
 * batch has been examined, so freeing is deferred to reap_closed(). */
static Conn *reap_head;

static void reap_closed(void) {
    while (reap_head) {
        Conn *next = reap_head->dl_next;
        conn_free(reap_head);
        reap_head = next;
    }
}

static void h2_session_destroy(H2Session *s);
static void h2_session_start(Conn *c);
static void h2_conn_update(Conn *c);
static void h2_run(Conn *c);
static void h2_on_client_event(Conn *c, uint32_t evts);
static void h2_on_backend_event(Conn *c, uint32_t evts);
static ssize_t h2_client_write_cb(Conn *c, const char *data, size_t len);
static void h2_feed_from_c_in(Conn *c);
static void h2_emit_early_hints(Conn *c);
static void h2_ws_backend_event(Conn *c, H2Stream *st, uint32_t evts);
static int h2_upgrade_start(Conn *c, const char *raw101, size_t raw101_len,
                            const char *h2set, size_t h2set_len);
static void handle_backend_done(Conn *c);

static const Site *pick_site(const Listener *listener, Slice host,
                             const Site *prefer);
static int site_rejects_host(const Site *site, Slice host);
static void handle_tls_progress(Conn *c, int can_read);
static void h2_sweep_stream(Conn *c);
static int setup_tls_for(const Config *conf, MfTlsContext **ctx_out,
                          const MfTlsCapability **cap_out, int verbose);

/* Deadlines normally increase (every activity extends one), so adds are the
 * O(1) append case; doubly-linked links make removal O(1) even with many
 * concurrent keep-alive connections. */
static void dl_add(Conn *c) {
    c->dl_next = NULL;
    c->dl_prev = NULL;
    if (!dl_tail || c->deadline >= dl_tail->deadline) {
        if (dl_tail) dl_tail->dl_next = c;
        else dl_head = c;
        c->dl_prev = dl_tail;
        dl_tail = c;
        return;
    }
    {
        Conn *p = dl_head;
        while (p->dl_next && p->dl_next->deadline <= c->deadline)
            p = p->dl_next;
        c->dl_next = p->dl_next;
        c->dl_prev = p;
        if (p->dl_next) p->dl_next->dl_prev = c;
        else dl_tail = c;
        p->dl_next = c;
    }
}

static void dl_remove(Conn *c) {
    if (c->dl_prev) c->dl_prev->dl_next = c->dl_next;
    else if (dl_head == c) dl_head = c->dl_next;
    if (c->dl_next) c->dl_next->dl_prev = c->dl_prev;
    else if (dl_tail == c) dl_tail = c->dl_prev;
    c->dl_next = NULL;
    c->dl_prev = NULL;
}

static void ctl_sync_conn(Conn *c) {
    if (!c || c->ctl_slot == UINT32_MAX) return;
    if (c->ctl_state_synced == (uint32_t)c->state &&
        c->ctl_deadline_synced == c->deadline)
        return;
    c->ctl_state_synced = (uint32_t)c->state;
    c->ctl_deadline_synced = c->deadline;
    mf_conn_update(c->ctl_slot, (uint32_t)c->state, c->deadline);
}

static void dl_set(Conn *c, uint64_t deadline) {
    if (c->deadline == deadline) return;
    /* Fast path: the tail holds the latest deadline, and backend activity
     * always pushes deadlines forward, so refreshing the tail stays sorted
     * without any list surgery. */
    if (c == dl_tail && deadline > c->deadline) {
        c->deadline = deadline;
        ctl_sync_conn(c);
        return;
    }
    dl_remove(c);
    c->deadline = deadline;
    dl_add(c);
    ctl_sync_conn(c);
}

static void dl_clear(Conn *c) {
    if (c->deadline) {
        dl_remove(c);
        c->deadline = 0;
        ctl_sync_conn(c);
    }
}

/* ---------- connection lifecycle ---------- */

int ep_fd; /* the worker's epoll instance (non-static: runtime.c registers
            * admin connections and the admin listener on it) */

/* Remove a backend fd from epoll before the backend may hand the fd to an
 * idle pool (closing would remove it, but pooled descriptors stay open). */
static void backend_ep_detach(Conn *c) {
    if (c && c->be_ep_done && c->be_fd >= 0) {
        epoll_ctl(ep_fd, EPOLL_CTL_DEL, c->be_fd, NULL);
        c->be_ep_done = 0;
    }
}

static void conn_close(Conn *c);
static void handle_write(Conn *c);
static void send_error(Conn *c, int status);
static void conn_update(Conn *c);
static void arm_request_deadline(Conn *c);
static void addr_to_str(const struct sockaddr_storage *addr, char *out,
                        size_t cap);

/* Formats the local (server-side) address of an accepted socket as
 * "ip:port" (or "[ip]:port" for IPv6) for forwarding headers. */
static void local_addr_str(int fd, char *out, size_t cap) {
    struct sockaddr_storage sa;
    socklen_t sl = sizeof(sa);
    char ip[INET6_ADDRSTRLEN];
    out[0] = 0;
    memset(&sa, 0, sizeof(sa));
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) return;
    if (sa.ss_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)&sa;
        if (!inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip))) return;
        snprintf(out, cap, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
    } else if (sa.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&sa;
        if (!inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip))) return;
        snprintf(out, cap, "[%s]:%u", ip, (unsigned)ntohs(a->sin6_port));
    }
}

/* Reset a response buffer and invalidate any per-connection response template. */
static void conn_out_reset(Conn *c) {
    c->fast_valid = 0;
    c->fast_sending = 0;
    c->tcp_corked = 0;
    c->fast_send_off = 0;
    buffer_clear(&c->out);
}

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

static void conn_close(Conn *c) {
    if (c->closing) return;
    c->closing = 1;
    dl_clear(c);
    if (c->tls) mf_tls_close_notify(c->tls);
    /* close() removes the fd from epoll (no duplicate descriptors). */
    close(c->fd);
    if (c->ctl_slot != UINT32_MAX) {
        mf_conn_del(c->ctl_slot);
        c->ctl_slot = UINT32_MAX;
    }
    /* Stats/log safety net for a request that ends by close without a
     * finish_request() (WebSocket tunnels, streamed backends, timeouts).
     * finish_request() already cleared req_id, so this runs only once. */
    {
        int log_status = c->ctl_status;
        uint64_t log_bytes = c->ctl_bytes;
        if (c->ctl_status) {
            mf_stat_request(c->site - cfg.sites, c->ctl_status, c->ctl_bytes);
            c->ctl_status = 0;
            c->ctl_bytes = 0;
        }
        if (c->req_id[0]) {
            const char *proto = c->req.minor ? "HTTP/1.1" : "HTTP/1.0";
            uint64_t lat_us = c->req_start_us
                                  ? now_us() - c->req_start_us : 0;
            mf_log_request(c->req_id, c->client,
                           c->req.method, c->req.target, proto,
                           log_status, log_bytes,
                           c->req.referer, c->req.user_agent,
                           c->site ? c->site->log_level
                                   : (unsigned)MF_LOG_INFO,
                           c->site ? c->site->log_format
                                   : (unsigned)MF_LOG_FORMAT_COMMON,
                           lat_us);
        }
    }
    if (c->entry) { cache_release(c->cache, c->entry); c->entry = NULL; }
    backend_ep_detach(c);
    if (c->backend) { backend_destroy(c->backend); c->backend = NULL; }
    if (c->ws) { ws_destroy(c->ws); c->ws = NULL; }
    if (c->tls) { mf_tls_conn_destroy(c->tls); c->tls = NULL; }
    if (c->h2s) { h2_session_destroy(c->h2s); c->h2s = NULL; }
    c->be_fd = -1;
    buffer_free(&c->in);
    buffer_free(&c->out);
    buffer_free(&c->early);
    buffer_free(&c->gw_req_headers);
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
            if (c->is_h2) {
                if (c->h2_stream)
                    h2_sweep_stream(c);
                else
                    conn_close(c);
                continue;
            }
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
                backend_ep_detach(c);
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
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 408: return "Request Timeout";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 416: return "Range Not Satisfiable";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 417: return "Expectation Failed";
    case 421: return "Misdirected Request";
    case 426: return "Upgrade Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 500: return "Internal Server Error";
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
        if (slice_ieq(name, "upgrade") &&
            (slice_ieq(value, "h2c") || slice_ieq(value, "h2")))
            saw_upgrade_h2 = 1;
        if (slice_ieq(name, "http2-settings") && value.n > 0)
            saw_settings = 1;
    }
    /* RFC 9113 §3.2.1 requires HTTP2-Settings header field. */
    return saw_conn_upgrade && saw_upgrade_h2 && saw_settings;
}

static void send_upgrade_h2(Conn *c) {
    HttpHeaderIter iter;
    Slice name, value, settings_val = {0};
    char buf101[256];
    int n101;
    if (!c->site->http2 || c->req.header_len == 0) {
        send_error(c, 400);
        conn_update(c);
        return;
    }
    http_header_iter_init(&c->req, c->in.data, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "http2-settings")) settings_val = value;
    }
    n101 = snprintf(buf101, sizeof(buf101),
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Connection: Upgrade\r\n"
                    "Upgrade: h2c\r\n\r\n");
    if (n101 <= 0 || (size_t)n101 >= sizeof(buf101) ||
        h2_upgrade_start(c, buf101, (size_t)n101,
                         settings_val.p ? settings_val.p : "",
                         settings_val.p ? settings_val.n : 0)) {
        if (!c->is_h2) send_error(c, 400);
        conn_update(c);
    }
}

/* ---------- API gateway helpers ---------- */

static void gateway_reset_request(Conn *c) {
    if (!c) return;
    c->api_key_id[0] = 0;
    c->gw_req_headers.len = 0;
    if (c->gw_req_headers.data) c->gw_req_headers.data[0] = 0;
    c->gw_req_headers_active = 0;
    c->gw_resp_filtered = 0;
}

static void gateway_make_vars(const Conn *c, MfGatewayVars *v) {
    memset(v, 0, sizeof(*v));
    v->api_key_id = c->api_key_id;
    v->client_ip = c->client;
    v->request_id = c->req_id[0] ? c->req_id : "-";
    if (c->req.method.p) {
        v->method = c->req.method.p;
        v->method_len = c->req.method.n;
    }
    if (c->path[0]) {
        v->path = c->path;
        v->path_len = strlen(c->path);
    } else if (c->req.target.p) {
        v->path = c->req.target.p;
        v->path_len = c->req.target.n;
    }
}

static void gateway_filter_response(Conn *c);

static void send_gateway_error(Conn *c, const MfGatewayResult *res,
                               const char *www_auth) {
    Buffer *out = &c->out;
    char body[384];
    int blen;
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    int status = res && res->status ? res->status : 401;
    const char *err = res && res->error ? res->error : "unauthorized";
    const char *reason = res && res->reason ? res->reason : "";
    if (status == 429) {
        blen = snprintf(body, sizeof(body),
                        "{\"error\":\"%s\",\"reason\":\"%s\","
                        "\"limit\":%u,\"retry_after\":%u}",
                        err, reason, res ? res->limit : 0,
                        res ? res->retry_after : 1);
    } else {
        blen = snprintf(body, sizeof(body),
                        "{\"error\":\"%s\",\"reason\":\"%s\"}",
                        err, reason);
    }
    if (blen < 0) blen = 0;
    if ((size_t)blen >= sizeof(body)) blen = (int)sizeof(body) - 1;
    conn_out_reset(c);
    buffer_printf(out, "HTTP/1.1 %d %s\r\n"
                       "Date: %s\r\n"
                       "Content-Type: application/json\r\n"
                       "Content-Length: %d\r\n",
                  status, status_text(status), http_date_now(), blen);
    if (www_auth)
        buffer_printf(out, "WWW-Authenticate: %s\r\n", www_auth);
    if (status == 429) {
        unsigned retry = res && res->retry_after ? res->retry_after : 1;
        buffer_printf(out,
                      "Retry-After: %u\r\n"
                      "X-RateLimit-Limit: %u\r\n"
                      "X-RateLimit-Remaining: 0\r\n",
                      retry, res ? res->limit : 0);
    }
    buffer_printf(out, "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                  reqid, c->req.keep_alive ? "keep-alive" : "close");
    if (slice_ieq(c->req.method, "HEAD")) {
        blen = 0; /* HEAD carries Content-Length but no body */
    } else {
        buffer_append(out, body, (size_t)blen);
    }
    c->state = 2;
    c->ctl_status = status;
    c->ctl_bytes = (uint64_t)blen;
    gateway_filter_response(c);
    dl_clear(c);
    conn_update(c);
}

static void gateway_filter_response(Conn *c) {
    MfGatewayVars vars;
    if (!c || !c->site || c->gw_resp_filtered) return;
    c->gw_resp_filtered = 1;
    if (!mf_gateway_has_response_transform(c->site)) return;
    gateway_make_vars(c, &vars);
    (void)mf_gateway_filter_response(c->site, &c->out, &vars);
}

/* Response-header transforms that can be baked into the per-connection
 * static response template.  The template only patches X-Request-Id and is
 * keyed by api_key_id, so rules that themselves use $request_id or rewrite
 * X-Request-Id stay on the generic per-request path. */
static int gateway_response_template_eligible(const Site *site) {
    unsigned i;
    if (!site || !site->resp_header_set_count ||
        site->resp_header_remove_count || site->resp_body_replace_count)
        return 0;
    for (i = 0; i < site->resp_header_set_count; i++) {
        const MfHeaderRule *hr = &site->resp_header_set[i];
        if (strcasecmp(hr->name, "X-Request-Id") == 0)
            return 0;
        if (strstr(hr->value, "$request_id") ||
            strstr(hr->value, "${request_id}"))
            return 0;
    }
    return 1;
}

static int gateway_apply_request(Conn *c, const char *raw, size_t raw_len) {
    MfGatewayResult res;
    if (!c || !c->site) return 0;
    memset(&res, 0, sizeof(res));
    if (c->site->api_auth) {
        if (mf_gateway_authenticate(c->site, raw, raw_len, &res)) {
            send_gateway_error(c, &res, "ApiKey");
            return -1;
        }
        snprintf(c->api_key_id, sizeof(c->api_key_id), "%s", res.api_key_id);
    }
    {
        int shared = (mf_ctl && cfg.workers > 1);
        MfGateway *gw = shared ? &mf_ctl->gateway : &g_gateway;
        if (c->site->rate_limit_count) {
            int limited;
            if (shared) mf_ctl_gateway_lock();
            limited = mf_gateway_rate_limit(gw, c->site,
                                            (unsigned)(c->site - cfg.sites),
                                            c->client, c->api_key_id, now_ms(),
                                            &res);
            if (shared) mf_ctl_gateway_unlock();
            if (limited) {
                send_gateway_error(c, &res, NULL);
                return -1;
            }
        }
        if (c->site->request_signing) {
            int bad;
            if (shared) mf_ctl_gateway_lock();
            bad = mf_gateway_check_signature(gw, c->site, raw, raw_len,
                                             c->req.method.p, c->req.method.n,
                                             c->req.target.p, c->req.target.n,
                                             c->req.body, c->req.body_len,
                                             (uint64_t)time(NULL), &res);
            if (shared) mf_ctl_gateway_unlock();
            if (bad) {
                send_gateway_error(c, &res, "Minnow-Signature");
                return -1;
            }
        }
    }
    if (mf_gateway_has_request_transform(c->site)) {
        MfGatewayVars vars;
        gateway_make_vars(c, &vars);
        if (mf_gateway_build_request_headers(c->site, raw, raw_len, &vars,
                                             &c->gw_req_headers)) {
            send_error(c, 500);
            return -1;
        }
        c->gw_req_headers_active = 1;
    }
    return 0;
}

static void send_error(Conn *c, int status) {
    const char *text = status_text(status);
    int is_head = slice_ieq(c->req.method, "HEAD");
    const char *body = is_head ? "" : text;
    Buffer *out = &c->out;
    conn_out_reset(c);
    /* X-Request-Id for tracing: echo client-supplied ID or our generated one. */
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    {
        char alt[64] = "";
        if (c->site && c->site->quic_listen_count)
            snprintf(alt, sizeof(alt), "Alt-Svc: h3=\":%u\"; ma=86400\r\n",
                     (unsigned)c->site->quic_listen[0].port);
        const char *date = http_date_now();
        if (status == 426) {
            buffer_printf(out, "HTTP/1.1 426 Upgrade Required\r\n"
                               "Date: %s\r\n"
                               "Upgrade: websocket\r\n"
                               "Sec-WebSocket-Version: 13\r\n"
                               "Content-Type: text/plain; charset=utf-8\r\n"
                               "Content-Length: %zu\r\n"
                               "%s"
                               "X-Request-Id: %s\r\n"
                               "Connection: %s\r\n\r\n%s",
                          date, strlen(text), alt, reqid,
                          c->req.keep_alive ? "keep-alive" : "close",
                          body);
        } else if (status == 503) {
            /* Paused site (admin `pause <site>`): tell the client to back off.
             * Keep-alive connections and WebSocket tunnels survive a pause. */
            buffer_printf(out, "HTTP/1.1 503 Service Unavailable\r\n"
                               "Date: %s\r\n"
                               "Retry-After: 5\r\n"
                               "Content-Type: text/plain; charset=utf-8\r\n"
                               "Content-Length: %zu\r\n"
                               "%s"
                               "X-Request-Id: %s\r\n"
                               "Connection: %s\r\n\r\n%s",
                          date, strlen(text), alt, reqid,
                          c->req.keep_alive ? "keep-alive" : "close",
                          body);
        } else {
            buffer_printf(out, "HTTP/1.1 %d %s\r\n"
                               "Date: %s\r\n"
                               "Content-Type: text/plain; charset=utf-8\r\n"
                               "Content-Length: %zu\r\n"
                               "%s"
                               "%s"
                               "X-Request-Id: %s\r\n"
                               "Connection: %s\r\n\r\n%s",
                          status, text, date, strlen(text), alt,
                          status == 405 ? "Allow: GET, HEAD\r\n" : "",
                          reqid,
                          c->req.keep_alive ? "keep-alive" : "close", body);
        }
    }
    c->state = 2;
    c->ctl_status = status; /* counted once at finish_request */
    c->ctl_bytes = is_head ? 0 : strlen(text);
    dl_clear(c);
    gateway_filter_response(c);
    conn_update(c);
}

static void send_redirect(Conn *c, const char *url) {
    Buffer *out = &c->out;
    conn_out_reset(c);
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    buffer_printf(out, "HTTP/1.1 301 Moved Permanently\r\n"
                       "Date: %s\r\n"
                       "Location: %s\r\n"
                       "Content-Length: 0\r\n"
                       "X-Request-Id: %s\r\n"
                       "Connection: %s\r\n\r\n",
                  http_date_now(), url, reqid,
                  c->req.keep_alive ? "keep-alive" : "close");
    c->state = 2;
    c->ctl_status = 301;
    c->ctl_bytes = 0;
    dl_clear(c);
    gateway_filter_response(c);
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
    if (c->closing || c->fake) return;
    if (c->h2_stream) {
        /* Per-stream HTTP/2 request context: the parent connection owns the
         * client fd and epoll registration; h2_run drives this stream. */
        ctl_sync_conn(c);
        return;
    }
    if (c->state == 2)
        dl_set(c, now_ms() +
                   (uint64_t)(c->site ? c->site->send_timeout : 60u) * 1000u);
    ctl_sync_conn(c);
    /* Apply configured response transforms before any eager flush; this also
     * covers static responses queued inside serve_static() (which calls us
     * before dispatch_request returns). */
    if (c->state == 2 && !c->gw_resp_filtered) {
        if (c->site && (c->site->resp_header_set_count ||
                        c->site->resp_header_remove_count ||
                        c->site->resp_body_replace_count))
            gateway_filter_response(c);
        else
            c->gw_resp_filtered = 1;
    }
    if (c->is_h2) { h2_conn_update(c); return; }
    /* Eager write pump: try the nonblocking flush immediately from the event
     * that produced the response. Only fall back to EPOLLOUT when the socket
     * would block or a streamed file still needs more writes. This removes
     * the EPOLLOUT transition + epoll_ctl round trip per keep-alive request. */
    if (c->state == 2 && !c->write_active) {
        handle_write(c);
        if (c->closing) return;
    }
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
                           c->file_rem > 0);
            if (wr) events |= EPOLLIN;
            /* A pending response (or a large streamed file with its header
             * flushed) must arm EPOLLOUT even when the last decrypt pump
             * left want_read set; only a write pump that genuinely needs
             * inbound records (tls_out_wait_read) waits for EPOLLIN. */
            if (ww || (pending && !c->tls_out_wait_read))
                events |= EPOLLOUT;
        } else {
            int pending = c->out.len != 0 ||
                          (c->mem_body && c->mem_body_off < c->mem_body_len) ||
                          (c->entry && !c->entry->data && c->file_rem > 0);
            events = pending ? EPOLLOUT : EPOLLIN;
        }
    }
    ev.data.ptr = c;
    ev.events = events;
    if (c->ep_ctl_done && c->ep_events == events)
        return; /* interest mask unchanged: no epoll_ctl syscall */
    if (epoll_ctl(ep_fd, c->ep_ctl_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                  c->fd, &ev)) {
        conn_close(c);
        return;
    }
    c->ep_ctl_done = 1;
    c->ep_events = events;
}

/* ---------- static file serving ---------- */

static uint16_t actual_port; /* set from getsockname in main */

static uint64_t path_hash64(const char *p) {
    uint64_t h = 14695981039346656037ULL;
    while (*p) {
        h ^= (unsigned char)*p++;
        h *= 1099511628211ULL;
    }
    return h;
}

static int site_vary_accept_encoding(const Site *site) {
    return site && (site->gzip || site->precompressed);
}

/* Non-recursive '*' glob match for same-origin URL path patterns (RFC 9842). */
static int dict_glob_match(const char *pat, const char *str) {
    const char *star = NULL, *ss = NULL;
    while (*str) {
        if (*pat == '*') {
            star = pat++;
            ss = str;
        } else if (*pat == *str) {
            pat++;
            str++;
        } else if (star) {
            pat = star + 1;
            str = ++ss;
        } else {
            return 0;
        }
    }
    while (*pat == '*') pat++;
    return *pat == 0;
}

static const DictRule *dict_target_rule(const Site *site, const char *url_path) {
    unsigned i;
    if (!site || !url_path) return NULL;
    for (i = 0; i < site->dict_rule_count; i++) {
        if (dict_glob_match(site->dict_rules[i].match, url_path))
            return &site->dict_rules[i];
    }
    return NULL;
}

/* Vary: Accept-Encoding always when compression is enabled, plus
 * Available-Dictionary (and Dictionary-ID when configured) on targets covered
 * by a use_as_dictionary rule so shared caches never mix dictionary variants. */
static void append_static_vary(Conn *c) {
    const DictRule *tr = dict_target_rule(c->site, c->path);
    if (tr) {
        buffer_puts(&c->out, "Vary: Accept-Encoding, Available-Dictionary");
        if (tr->id[0]) buffer_puts(&c->out, ", Dictionary-ID");
        buffer_puts(&c->out, "\r\n");
    } else if (site_vary_accept_encoding(c->site)) {
        buffer_puts(&c->out, "Vary: Accept-Encoding\r\n");
    }
}

static void sf_escape_cstr(char *dst, size_t cap, const char *src) {
    size_t o = 0;
    for (; *src && o + 2 < cap; src++) {
        if (*src == '"' || *src == '\\') dst[o++] = '\\';
        dst[o++] = *src;
    }
    dst[o] = 0;
}

/* RFC 9842 §2.1 Use-As-Dictionary on dictionary resources and §3 Link
 * rel="compression-dictionary" discovery header on matching target resources. */
static void append_dict_link_and_uad(Conn *c) {
    unsigned i;
    const Site *site = c->site;
    const DictRule *tr;
    int has_cc = (c->cache && c->cache->cache_max_age != 0);
    char em[600], ei[2100];

    if (!site || !site->dict_rule_count) return;
    for (i = 0; i < site->dict_rule_count; i++) {
        const DictRule *r = &site->dict_rules[i];
        if (strcmp(r->url, c->path) != 0) continue;
        sf_escape_cstr(em, sizeof(em), r->match);
        if (r->id[0]) {
            sf_escape_cstr(ei, sizeof(ei), r->id);
            buffer_printf(&c->out, "Use-As-Dictionary: match=\"%s\", id=\"%s\"\r\n",
                          em, ei);
        } else {
            buffer_printf(&c->out, "Use-As-Dictionary: match=\"%s\"\r\n", em);
        }
        /* Dictionary resource must be fresh or stale-allowed (§2.2.1, §3). */
        if (!has_cc)
            buffer_puts(&c->out, "Cache-Control: public, max-age=31536000\r\n");
    }
    tr = dict_target_rule(site, c->path);
    if (tr)
        buffer_printf(&c->out, "Link: <%s>; rel=\"compression-dictionary\"\r\n",
                      tr->url);
}

static int dict_check_id_header(const HttpRequest *req, const DictRule *rule) {
    char idbuf[1100];
    size_t idlen = 0, want = strlen(rule->id);
    if (!want) return 1;
    if (!req->dictionary_id.p || !req->dictionary_id.n) return 0;
    if (http_parse_sf_string(req->dictionary_id, idbuf, sizeof(idbuf), &idlen) != 0)
        return 0;
    return idlen == want && idlen <= 1024 && memcmp(idbuf, rule->id, want) == 0;
}

/* RFC 9842 §4/§5: verify fixed magic + embedded 32-byte SHA-256 of the external
 * dictionary against the client's Available-Dictionary hash BEFORE serving. */
static int sidecar_dict_hash_matches(CacheEntry *se, int is_dcb,
                                     const uint8_t hash[32]) {
    uint8_t hdr[40];
    size_t need = is_dcb ? 36 : 40;

    if (!se) return 0;
    if (is_dcb) {
        if (se->stat.size < 40) return 0; /* 36B header + non-trivial stream */
    } else {
        if (se->stat.size < 48) return 0; /* 40B skippable hdr + zstd frame */
    }
    if (se->data) {
        memcpy(hdr, se->data, need);
    } else {
        int ok_read = 0, attempt;
        for (attempt = 0; attempt < 8 && !ok_read; attempt++) {
            ssize_t n = pread((int)se->file, hdr, need, 0);
            if (n == (ssize_t)need) ok_read = 1;
            else if (n >= 0) return 0; /* short read: unexpected on regular file */
            else if (errno != EINTR) return 0;
        }
        if (!ok_read) return 0;
    }
    if (is_dcb) {
        static const uint8_t magic[4] = {0xff, 0x44, 0x43, 0x42};
        if (memcmp(hdr, magic, 4) != 0) return 0;
        return memcmp(hdr + 4, hash, 32) == 0;
    } else {
        static const uint8_t magic[8] = {0x5e, 0x2a, 0x4d, 0x18,
                                         0x20, 0x00, 0x00, 0x00};
        if (memcmp(hdr, magic, 8) != 0) return 0;
        return memcmp(hdr + 8, hash, 32) == 0;
    }
}

/* RFC 7838 Alt-Svc: advertise the site's QUIC (HTTP/3 over UDP) endpoint on
 * TCP responses (HTTP/1.1, TLS, HTTP/2 share c->out header text). */
static void append_alt_svc(Conn *c) {
    const Site *site = c ? c->site : NULL;
    if (!site || !site->quic_listen_count) return;
    buffer_printf(&c->out, "Alt-Svc: h3=\":%u\"; ma=86400\r\n",
                  (unsigned)site->quic_listen[0].port);
}

static void make_variant_etag(char out[64], const char *base, const char *suffix) {
    size_t bl = strlen(base), sl = strlen(suffix);
    if (bl >= 2 && base[bl - 1] == '"' && bl + sl + 1 < 64) {
        memcpy(out, base, bl - 1);
        memcpy(out + bl - 1, suffix, sl);
        out[bl - 1 + sl] = '"';
        out[bl + sl] = 0;
    } else {
        snprintf(out, 64, "%.46s%.17s", base, suffix);
    }
}

static void serve_304_variant(Conn *c, const char *etag, uint64_t mtime,
                              const char *content_encoding) {
    Buffer *out = &c->out;
    char date[30];
    http_format_date(mtime, date);
    conn_out_reset(c);
    const char *reqid = c->req_id[0] ? c->req_id : "-";
    buffer_printf(out, "HTTP/1.1 304 Not Modified\r\n"
                       "Date: %s\r\n"
                       "ETag: %s\r\n"
                       "Last-Modified: %s\r\n",
                  http_date_now(), etag, date);
    if (content_encoding)
        buffer_printf(out, "Content-Encoding: %s\r\n", content_encoding);
    append_static_vary(c);
    if (c->cache && c->cache->cache_max_age)
        buffer_printf(out, "Cache-Control: public, max-age=%u\r\n",
                      c->cache->cache_max_age);
    append_dict_link_and_uad(c);
    append_alt_svc(c);
    buffer_printf(out, "X-Request-Id: %s\r\n"
                       "Connection: %s\r\n\r\n",
                  reqid, c->req.keep_alive ? "keep-alive" : "close");
    c->state = 2;
    c->entry = NULL;
    c->file_rem = 0;
    c->file_off = 0;
    c->ctl_status = 304;
    c->ctl_bytes = 0; /* no body */
    conn_update(c);
}

/* ---------- RFC 9110 preconditions and byte ranges ---------- */

/* RFC 9110 §8.8.3 entity-tag comparison against a request field list.
 * Handles comma-separated lists (commas inside quotes preserved), optional
 * W/ weak prefixes, and '*' wildcard. strong != 0 selects strong comparison
 * (both tags must be non-weak and byte-identical); strong == 0 is weak. */
static int etag_list_match(Slice list, const char *etag, int strong) {
    size_t i = 0, el = strlen(etag);
    int e_weak = (el >= 2 && etag[0] == 'W' && etag[1] == '/');
    /* Compute opaque-tag pointer/length of current etag cleanly. */
    size_t e_pos = (e_weak ? 2u : 0u);
    size_t e_body_off = e_pos + 1; /* past opening quote */
    size_t e_body_len = (el > e_pos + 2) ? (el - e_pos - 2) : 0;

    while (i < list.n) {
        size_t tok_start, tok_end;
        int c_weak = 0;
        while (i < list.n && (list.p[i] == ' ' || list.p[i] == '\t' || list.p[i] == ',')) i++;
        if (i >= list.n) break;
        if (list.p[i] == '*') {
            size_t j = i + 1;
            while (j < list.n && (list.p[j] == ' ' || list.p[j] == '\t')) j++;
            if (j == list.n || list.p[j] == ',') return 1; /* '*' matches */
        }
        if (i + 1 < list.n && list.p[i] == 'W' && list.p[i + 1] == '/') {
            c_weak = 1;
            i += 2;
        }
        if (i >= list.n || list.p[i] != '"') {
            while (i < list.n && list.p[i] != ',') i++;
            continue;
        }
        i++; /* opening quote */
        tok_start = i;
        while (i < list.n && list.p[i] != '"') i++;
        tok_end = i;
        if (i < list.n) i++; /* closing quote */
        while (i < list.n && list.p[i] != ',') i++; /* skip to next list item */
        if (strong && (c_weak || e_weak)) continue;
        if (tok_end - tok_start == e_body_len &&
            (e_body_len == 0 || memcmp(list.p + tok_start, etag + e_body_off, e_body_len) == 0))
            return 1;
    }
    return 0;
}

typedef struct { uint64_t start, end; } ByteRange;

/* Parse RFC 9110 §14.1 Range header (bytes unit).
 * Returns 0 = usable ranges (1..8 after merge), 1 = ignore Range header
 * (unknown unit, malformed syntax, or excessive tiny ranges), 2 = valid
 * syntax but unsatisfiable on this representation (respond 416). */
static int parse_range_header(Slice r, uint64_t fsize, ByteRange *out, unsigned *count) {
    size_t pos = 0, specs = 0, nout = 0;
    if (r.n < 6 || strncasecmp(r.p, "bytes", 5) || r.p[5] != '=') return 1;
    pos = 6;
    while (pos < r.n && (r.p[pos] == ' ' || r.p[pos] == '\t')) pos++;
    if (pos >= r.n) return 1;

    while (pos < r.n) {
        size_t st, en, j;
        uint64_t a = 0, b = 0;
        int has_b = 0, bad_unsat = 0;
        while (pos < r.n && (r.p[pos] == ' ' || r.p[pos] == '\t')) pos++;
        st = pos;
        while (pos < r.n && r.p[pos] != ',') pos++;
        en = pos;
        if (pos < r.n && r.p[pos] == ',') pos++;
        while (en > st && (r.p[en - 1] == ' ' || r.p[en - 1] == '\t')) en--;
        if (++specs > 16) return 1; /* excessive range count: ignore safely */
        if (st == en) return 1;     /* empty member -> malformed */

        j = st;
        if (r.p[j] == '-') {
            j++;
            if (j == en) return 1; /* bare '-' invalid */
            for (; j < en; j++) {
                unsigned char ch = (unsigned char)r.p[j];
                if (ch < '0' || ch > '9' || a > (UINT64_MAX - (ch - '0')) / 10) return 1;
                a = a * 10 + (ch - '0');
            }
            if (a == 0 || fsize == 0) bad_unsat = 1;
            else {
                uint64_t len = a < fsize ? a : fsize;
                a = fsize - len;
                b = fsize - 1;
            }
        } else {
            for (; j < en && r.p[j] != '-'; j++) {
                unsigned char ch = (unsigned char)r.p[j];
                if (ch < '0' || ch > '9' || a > (UINT64_MAX - (ch - '0')) / 10) return 1;
                a = a * 10 + (ch - '0');
            }
            if (j == en || r.p[j] != '-') return 1;
            j++; /* past '-' */
            if (j < en) {
                has_b = 1;
                for (; j < en; j++) {
                    unsigned char ch = (unsigned char)r.p[j];
                    if (ch < '0' || ch > '9' || b > (UINT64_MAX - (ch - '0')) / 10) return 1;
                    b = b * 10 + (ch - '0');
                }
            }
            if (has_b && b < a) return 1; /* last-byte-pos < first-byte-pos: invalid */
            if (fsize == 0 || a >= fsize) bad_unsat = 1;
            else {
                if (!has_b || b >= fsize) b = fsize - 1;
            }
        }
        if (!bad_unsat) {
            if (nout >= 8) return 1; /* too many non-mergeable pieces */
            out[nout].start = a;
            out[nout].end = b;
            nout++;
        }
    }
    if (nout == 0) return 2;

    /* Sort by start and merge overlapping/adjacent ranges (RFC 9110 §14.2). */
    for (size_t i = 1; i < nout; i++) {
        ByteRange key = out[i];
        size_t k = i;
        while (k > 0 && out[k - 1].start > key.start) {
            out[k] = out[k - 1];
            k--;
        }
        out[k] = key;
    }
    {
        unsigned m = 0, i;
        for (i = 0; i < nout; i++) {
            if (m > 0 && (out[m - 1].end == UINT64_MAX ||
                          out[i].start <= out[m - 1].end + 1)) {
                if (out[i].end > out[m - 1].end) out[m - 1].end = out[i].end;
            } else {
                out[m++] = out[i];
            }
        }
        *count = m;
    }
    return *count ? 0 : 2;
}

static int if_range_allows(Slice ir, const CacheEntry *entry) {
    if (!ir.p || !ir.n) return 1;
    if (ir.p[0] == '"') {
        size_t el = strlen(entry->etag);
        /* Strong entity-tag exact match; W/ never matches If-Range. */
        return ir.n == el && !memcmp(ir.p, entry->etag, el) &&
               !(el >= 2 && entry->etag[0] == 'W');
    }
    if (ir.n >= 2 && ir.p[0] == 'W' && ir.p[1] == '/') return 0;
    {
        uint64_t epoch = 0;
        char lm[30];
        if (http_parse_date(ir, &epoch)) return 0;
        http_format_date(entry->stat.mtime_sec, lm);
        return ir.n == strlen(lm) && memcmp(ir.p, lm, ir.n) == 0;
    }
}

static void queue_static_status(Conn *c, CacheEntry *entry, int status,
                                uint64_t range_start, uint64_t range_end,
                                int include_content_range,
                                const char *ctype, const char *body) {
    Buffer *out = &c->out;
    size_t blen = body ? strlen(body) : 0;
    const char *mime = ctype ? ctype : http_mime(c->path);
    char lm[30];
    http_format_date(entry->stat.mtime_sec, lm);
    conn_out_reset(c);
    if (status == 206)
        buffer_puts(out, "HTTP/1.1 206 Partial Content\r\n");
    else
        buffer_printf(out, "HTTP/1.1 %d %s\r\n", status, status_text(status));
    buffer_printf(out, "Content-Type: %s\r\n"
                       "Content-Length: %zu\r\n",
                  mime, blen);
    if (include_content_range) {
        if (status == 416)
            buffer_printf(out, "Content-Range: bytes */%llu\r\n",
                          (unsigned long long)entry->stat.size);
        else
            buffer_printf(out, "Content-Range: bytes %llu-%llu/%llu\r\n",
                          (unsigned long long)range_start,
                          (unsigned long long)range_end,
                          (unsigned long long)entry->stat.size);
    }
    buffer_printf(out, "Date: %s\r\nAccept-Ranges: bytes\r\nETag: %s\r\nLast-Modified: %s\r\n",
                  http_date_now(), entry->etag, lm);
    append_static_vary(c);
    if (c->cache && c->cache->cache_max_age)
        buffer_printf(out, "Cache-Control: public, max-age=%u\r\n",
                      c->cache->cache_max_age);
    append_alt_svc(c);
    buffer_printf(out, "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                  c->req_id[0] ? c->req_id : "-",
                  c->req.keep_alive ? "keep-alive" : "close");
    if (blen) buffer_append(out, body, blen);
    c->file_rem = 0;
    c->file_off = 0;
    c->state = 2;
    c->ctl_status = (uint32_t)status;
    c->ctl_bytes = blen;
}

/* Returns 1 if the request was fully answered (queued or closed). */

/* Candidate codings for Accept-Encoding selection (RFC 9110 §12.5.3). */
enum { CAND_DCB = 0, CAND_DCZ = 1, CAND_ZSTD = 2, CAND_BR = 3, CAND_GZIP = 4,
       NCAND = 5 };

static CacheEntry *lookup_sidecar(Conn *c, const char *fs, const char *ext) {
    char sfs[MF_PATH_LEN * 2 + MF_NAME_LEN + 16];
    CacheEntry *se = NULL;
    int n = snprintf(sfs, sizeof(sfs), "%s%s", fs, ext);
    int rc;
    if (n <= 0 || (size_t)n >= sizeof(sfs)) return NULL;
    rc = cache_lookup_ex(c->cache, sfs, now_ms(), c->req.cache_no_cache, &se);
    if (rc != 0 || !se) return NULL;
    if (se->stat.size == 0) {
        cache_release(c->cache, se);
        return NULL;
    }
    return se;
}

static int try_gzip_sidecar(Conn *c, const char *fs, CacheEntry **out_se,
                            const unsigned char **out_d, size_t *out_n) {
    CacheEntry *se = lookup_sidecar(c, fs, ".gz");
    if (!se) return 0;
    *out_se = se;
    *out_d = se->data;
    *out_n = (size_t)se->stat.size;
    return 1;
}

static int h2_serve_static_fast(Conn *c, CacheEntry *entry, int is_head);

static int serve_static(Conn *c) {
    CacheEntry *entry = NULL;        /* identity representation entry */
    CacheEntry *sidecar = NULL;      /* selected sidecar CacheEntry (owned ref) */
    const unsigned char *rep_data = NULL;
    size_t rep_size = 0;
    const char *content_encoding = NULL;
    const char *etag_suffix = NULL;
    char etag_suffix_buf[32];
    const DictRule *target_rule = NULL;
    uint8_t avail_hash[32];
    int have_avail_hash = 0;
    char vetag[64];
    uint64_t mtime_out;
    char fs[MF_PATH_LEN * 2 + MF_NAME_LEN + 2];
    const Site *site = c->site;
    size_t root_len;
    int r, is_head;
    int gw_resp_xform = mf_gateway_has_response_transform(site);
    int gw_template_ok = !gw_resp_xform ||
                         gateway_response_template_eligible(site);

    /* Preconditions only run after method and existence checks (RFC 9110
     * §13.2.1: non-2xx/412 outcomes take precedence). */
    if (c->req.method.n && !slice_ieq(c->req.method, "GET") &&
        !slice_ieq(c->req.method, "HEAD")) {
        send_error(c, 405);
        conn_update(c);
        return 1;
    }
    is_head = slice_ieq(c->req.method, "HEAD");

    root_len = strlen(site->root);
    {
        size_t path_len = strlen(c->path);
        size_t idx_len = site->index[0] ? strlen(site->index) : 0;
        if (root_len + path_len + 1 > sizeof(fs)) {
            send_error(c, 404);
            conn_update(c);
            return 1;
        }
        memcpy(fs, site->root, root_len);
        memcpy(fs + root_len, c->path, path_len + 1);
        /* Fast path for directory URLs ending in '/': append the index file
         * before the cache lookup instead of opening the directory (403)
         * and falling back on every request. */
        if (idx_len && path_len && c->path[path_len - 1] == '/') {
            if (root_len + path_len + idx_len + 1 > sizeof(fs)) {
                send_error(c, 403);
                conn_update(c);
                return 1;
            }
            memcpy(fs + root_len + path_len, site->index, idx_len + 1);
        }
        {
            uint64_t cnow = now_ms();
            entry = cache_lookup_hint(c->cache, fs, cnow,
                                      c->req.cache_no_cache, c->cache_hint,
                                      &r);
            if (r == 403 && idx_len &&
                !(path_len && c->path[path_len - 1] == '/')) {
                size_t len = strlen(fs);
                if (len + 1 + idx_len < sizeof(fs)) {
                    fs[len] = '/';
                    memcpy(fs + len + 1, site->index, idx_len + 1);
                    entry = cache_lookup_hint(c->cache, fs, cnow,
                                              c->req.cache_no_cache,
                                              c->cache_hint, &r);
                }
            }
            if (!r && entry) c->cache_hint = entry;
        }
    }
    if (r || !entry) {
        send_error(c, r == 404 ? 404 : r == 403 ? 403 : 500);
        conn_update(c);
        return 1;
    }

    /* Content negotiation (RFC 9110 §12.5.3 + RFC 9842 §6) selects the
     * representation BEFORE preconditions and range evaluation. Byte ranges
     * with a Range header are served over the identity representation so byte
     * offsets are unambiguous. */
    target_rule = dict_target_rule(site, c->path);
    if (target_rule && c->req.available_dictionary.p &&
        c->req.available_dictionary.n > 0) {
        if (http_decode_available_dictionary(c->req.available_dictionary,
                                             avail_hash) == 0)
            have_avail_hash = 1;
    }
    if (c->req.has_accept_encoding &&
        (!c->req.range.p || c->req.range.n == 0)) {
        AcceptEncoding ae;
        int order[NCAND], qs[NCAND], i, j, chosen = -1;
        http_accept_encoding_parse(c->req.accept_encoding, 1, &ae);
        qs[CAND_DCB]  = ae.dcb_q;
        qs[CAND_DCZ]  = ae.dcz_q;
        qs[CAND_ZSTD] = ae.zstd_q;
        qs[CAND_BR]   = ae.br_q;
        qs[CAND_GZIP] = ae.gzip_q;
        for (i = 0; i < NCAND; i++) order[i] = i;
        /* Sort by client q desc; equal q keeps server order
         * dcb > dcz > zstd > br > gzip (RFC 9842 Fig. 1 prefers dictionary delta). */
        for (i = 0; i < NCAND; i++) {
            for (j = i + 1; j < NCAND; j++) {
                int a = order[i], b = order[j];
                if (qs[b] > qs[a] || (qs[b] == qs[a] && b < a)) {
                    order[i] = b; order[j] = a;
                }
            }
        }
        for (i = 0; i < NCAND && chosen < 0; i++) {
            int cand = order[i];
            if (qs[cand] <= 0) continue;
            if ((cand == CAND_DCB || cand == CAND_DCZ) && have_avail_hash &&
                target_rule) {
                int is_dcb = (cand == CAND_DCB);
                if (dict_check_id_header(&c->req, target_rule)) {
                    CacheEntry *se = lookup_sidecar(c, fs,
                                                    is_dcb ? ".dcb" : ".dcz");
                    if (se) {
                        if (sidecar_dict_hash_matches(se, is_dcb, avail_hash)) {
                            sidecar = se;
                            content_encoding = is_dcb ? "dcb" : "dcz";
                            snprintf(etag_suffix_buf, sizeof(etag_suffix_buf),
                                     is_dcb ? "-dcb-%02x%02x%02x%02x"
                                            : "-dcz-%02x%02x%02x%02x",
                                     avail_hash[0], avail_hash[1],
                                     avail_hash[2], avail_hash[3]);
                            etag_suffix = etag_suffix_buf;
                            rep_data = se->data;
                            rep_size = (size_t)se->stat.size;
                            chosen = cand;
                        } else {
                            /* Never serve a delta compressed for another dict. */
                            cache_release(c->cache, se);
                        }
                    }
                }
            } else if (cand == CAND_ZSTD && site->precompressed) {
                CacheEntry *se = lookup_sidecar(c, fs, ".zst");
                if (se) {
                    sidecar = se;
                    content_encoding = "zstd";
                    etag_suffix = "-zstd";
                    rep_data = se->data;
                    rep_size = (size_t)se->stat.size;
                    chosen = cand;
                }
            } else if (cand == CAND_BR && site->precompressed) {
                CacheEntry *se = lookup_sidecar(c, fs, ".br");
                if (se) {
                    sidecar = se;
                    content_encoding = "br";
                    etag_suffix = "-br";
                    rep_data = se->data;
                    rep_size = (size_t)se->stat.size;
                    chosen = cand;
                }
            } else if (cand == CAND_GZIP) {
                int want_gz = 0, want_dyn = 0, ok = 0;
                if (site->precompressed && site->prefer_precompressed) want_gz = 1;
                if (site->gzip) want_dyn = 1;
                if (!want_gz && site->precompressed) want_gz = 1;
                for (j = 0; j < 2 && !ok; j++) {
                    int phase = (want_gz && want_dyn)
                                    ? ((site->prefer_precompressed ? 0 : 1) == j ? 0 : 1)
                                    : (want_gz ? 0 : 1);
                    if (phase == 0) {
                        ok = try_gzip_sidecar(c, fs, &sidecar, &rep_data, &rep_size);
                        if (ok) {
                            content_encoding = "gzip";
                            etag_suffix = "-gzip";
                            chosen = cand;
                        }
                    } else if (site->gzip &&
                               config_gzip_mime(site, http_mime(fs)) &&
                               entry->stat.size >= site->gzip_min_size &&
                               entry->stat.size <= site->gzip_max_size) {
                        const unsigned char *gzd = NULL;
                        size_t gzl = 0;
                        if (cache_gzip_variant(c->cache, entry, site, &gzd, &gzl) == 0 &&
                            gzd && gzl) {
                            rep_data = gzd;
                            rep_size = gzl;
                            content_encoding = "gzip";
                            etag_suffix = "-gzip";
                            chosen = cand;
                            ok = 1;
                        }
                    }
                }
            }
        }
        if (chosen < 0 && ae.identity_q <= 0) {
            /* Client forbids identity and accepts none of our available codings. */
            cache_release(c->cache, entry);
            send_error(c, 406);
            conn_update(c);
            return 1;
        }
    }

    /* Compute selected representation validators. */
    if (content_encoding) {
        make_variant_etag(vetag, entry->etag, etag_suffix);
        mtime_out = entry->stat.mtime_sec;
    } else {
        snprintf(vetag, sizeof(vetag), "%s", entry->etag);
        mtime_out = entry->stat.mtime_sec;
        rep_data = entry->data;
        rep_size = (size_t)entry->stat.size;
    }

    /* RFC 9110 §13.2.2 precedence against selected representation:
     * 1. If-Match  2. If-Unmodified-Since  3. If-None-Match  4. If-Modified-Since */
    if (c->req.if_match.p) {
        if (!etag_list_match(c->req.if_match, vetag, 1)) {
            if (sidecar) cache_release(c->cache, sidecar);
            cache_release(c->cache, entry);
            send_error(c, 412);
            conn_update(c);
            return 1;
        }
    } else if (c->req.if_unmodified_since.p) {
        uint64_t epoch = 0;
        if (http_parse_date(c->req.if_unmodified_since, &epoch) == 0 &&
            mtime_out > epoch) {
            if (sidecar) cache_release(c->cache, sidecar);
            cache_release(c->cache, entry);
            send_error(c, 412);
            conn_update(c);
            return 1;
        }
    }

    if (c->req.if_none_match.p) {
        if (etag_list_match(c->req.if_none_match, vetag, 0)) {
            serve_304_variant(c, vetag, mtime_out, content_encoding);
            if (sidecar) cache_release(c->cache, sidecar);
            cache_release(c->cache, entry);
            return 1;
        }
    } else if (c->req.if_modified_since.p) {
        uint64_t epoch = 0;
        if (http_parse_date(c->req.if_modified_since, &epoch) == 0 &&
            mtime_out <= epoch) {
            serve_304_variant(c, vetag, mtime_out, content_encoding);
            if (sidecar) cache_release(c->cache, sidecar);
            cache_release(c->cache, entry);
            return 1;
        }
    }

    /* Byte ranges apply to GET requests over identity representation only. */
    if (!content_encoding && c->req.range.p && c->req.range.n &&
        slice_ieq(c->req.method, "GET")) {
        ByteRange ranges[8];
        unsigned rcnt = 0, i;
        int pr = parse_range_header(c->req.range, entry->stat.size, ranges, &rcnt);
        if (pr == 2) {
            queue_static_status(c, entry, 416, 0, 0, 1, "text/plain; charset=utf-8",
                                "Range Not Satisfiable\n");
            cache_release(c->cache, entry);
            conn_update(c);
            return 1;
        }
        if (pr == 0 && if_range_allows(c->req.if_range, entry)) {
            if (rcnt == 1) {
                uint64_t a = ranges[0].start, b = ranges[0].end;
                uint64_t rlen = b - a + 1;
                char date[30], hdr[512];
                const char *mime = http_mime(fs);
                int hn;
                http_format_date(entry->stat.mtime_sec, date);
                hn = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 206 Partial Content\r\n"
                    "Date: %s\r\n"
                    "Content-Type: %s\r\nContent-Length: %llu\r\n"
                    "Content-Range: bytes %llu-%llu/%llu\r\n"
                    "Accept-Ranges: bytes\r\nETag: %s\r\nLast-Modified: %s\r\n",
                    http_date_now(), mime, (unsigned long long)rlen,
                    (unsigned long long)a, (unsigned long long)b,
                    (unsigned long long)entry->stat.size,
                    entry->etag, date);
                conn_out_reset(c);
                if (hn > 0) buffer_append(&c->out, hdr, (size_t)hn);
                append_static_vary(c);
                if (c->cache && c->cache->cache_max_age)
                    buffer_printf(&c->out, "Cache-Control: public, max-age=%u\r\n",
                                  c->cache->cache_max_age);
                append_dict_link_and_uad(c);
                append_alt_svc(c);
                buffer_printf(&c->out, "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                              c->req_id[0] ? c->req_id : "-",
                              c->req.keep_alive ? "keep-alive" : "close");
                if (entry->data) {
                    buffer_append(&c->out, entry->data + a, (size_t)rlen);
                    cache_release(c->cache, entry);
                    c->entry = NULL;
                    c->file_rem = 0;
                } else {
                    c->entry = entry;
                    c->file_off = a;
                    c->file_rem = rlen;
                }
                c->state = 2;
                c->ctl_status = 206;
                c->ctl_bytes = rlen;
                conn_update(c);
                return 1;
            }
            /* Multiple ranges: multipart/byteranges body (RFC 9110 §14.6.1). */
            {
                const char *bnd = "MinnowByteRange7f3a91";
                Buffer mb = {0};
                uint64_t total_data = 0;
                int okb = 1;
                for (i = 0; i < rcnt; i++) {
                    if (ranges[i].end - ranges[i].start > 32u * 1024u * 1024u ||
                        total_data > 32u * 1024u * 1024u - (ranges[i].end - ranges[i].start))
                        { okb = 0; break; }
                    total_data += ranges[i].end - ranges[i].start + 1;
                }
                for (i = 0; okb && i < rcnt; i++) {
                    uint64_t a = ranges[i].start, b = ranges[i].end, rlen = b - a + 1;
                    buffer_printf(&mb,
                        "--%s\r\nContent-Type: %s\r\n"
                        "Content-Range: bytes %llu-%llu/%llu\r\n\r\n",
                        bnd, http_mime(fs), (unsigned long long)a,
                        (unsigned long long)b, (unsigned long long)entry->stat.size);
                    if (entry->data) {
                        buffer_append(&mb, entry->data + a, (size_t)rlen);
                    } else {
                        uint64_t done = 0;
                        while (done < rlen) {
                            char tmp[16384];
                            uint64_t left = rlen - done;
                            size_t want = left < sizeof(tmp) ? (size_t)left : sizeof(tmp);
                            ssize_t n = pread(entry->file, tmp, want, (off_t)(a + done));
                            if (n > 0) {
                                if (buffer_append(&mb, tmp, (size_t)n)) { okb = 0; break; }
                                done += (uint64_t)n;
                            } else if (n < 0 && errno == EINTR) continue;
                            else { okb = 0; break; }
                        }
                    }
                    buffer_puts(&mb, "\r\n");
                }
                buffer_printf(&mb, "--%s--\r\n", bnd);
                if (okb) {
                    char date[30], hdr[512], ctype[128];
                    int hn;
                    http_format_date(entry->stat.mtime_sec, date);
                    snprintf(ctype, sizeof(ctype),
                             "multipart/byteranges; boundary=%s", bnd);
                    hn = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 206 Partial Content\r\n"
                        "Date: %s\r\n"
                        "Content-Type: %s\r\nContent-Length: %zu\r\n"
                        "Accept-Ranges: bytes\r\nETag: %s\r\nLast-Modified: %s\r\n",
                        http_date_now(), ctype, mb.len, entry->etag, date);
                    conn_out_reset(c);
                    if (hn > 0) buffer_append(&c->out, hdr, (size_t)hn);
                    append_static_vary(c);
                    if (c->cache && c->cache->cache_max_age)
                        buffer_printf(&c->out,
                                      "Cache-Control: public, max-age=%u\r\n",
                                      c->cache->cache_max_age);
                    append_dict_link_and_uad(c);
                    append_alt_svc(c);
                    buffer_printf(&c->out, "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                                  c->req_id[0] ? c->req_id : "-",
                                  c->req.keep_alive ? "keep-alive" : "close");
                    buffer_append(&c->out, mb.data, mb.len);
                    c->ctl_bytes = mb.len;
                    c->ctl_status = 206;
                    c->state = 2;
                    c->file_rem = 0;
                    c->entry = NULL;
                    cache_release(c->cache, entry);
                    buffer_free(&mb);
                    conn_update(c);
                    return 1;
                }
                buffer_free(&mb);
            }
        }
    }

    /* Full 200 response (identity, dynamic gzip or precompressed sidecar). */
    if (!content_encoding && c->is_h2) {
        int hr = h2_serve_static_fast(c, entry, is_head);
        if (hr == 1) return 1;
        if (hr < 0) {
            cache_release(c->cache, entry);
            send_error(c, 500);
            return 1;
        }
    }
    if (!content_encoding && !c->is_h2 && !c->tls && !c->fake && !is_head &&
        c->fast_valid && !c->fast_sending && c->fast_site == site &&
        c->fast_entry == entry && c->fast_data == entry->data &&
        c->fast_size == (size_t)entry->stat.size &&
        c->fast_path_hash == path_hash64(fs) &&
        c->req.keep_alive && c->req_id[0] && strlen(c->req_id) == 16 &&
        gw_template_ok && !site->early_hints &&
        (!gw_resp_xform ||
         strcmp(c->fast_api_key_id, c->api_key_id) == 0) &&
        strcmp(c->fast_etag, entry->etag) == 0 &&
        c->out.data && c->out.cap >= c->fast_len + 1) {
        memcpy(c->out.data + c->fast_reqid_off, c->req_id, 16);
        if (c->fast_date_off)
            memcpy(c->out.data + c->fast_date_off, http_date_now(), 29);
        c->out.len = c->fast_len;
        c->entry = entry;
        c->file_off = 0;
        c->file_rem = 0;
        c->state = 2;
        c->fast_sending = 1;
        c->fast_send_off = 0;
        if (gw_resp_xform) c->gw_resp_filtered = 1;
        c->ctl_status = 200;
        c->ctl_bytes = is_head ? 0 : (uint64_t)entry->stat.size;
        conn_update(c);
        return 1;
    }
    conn_out_reset(c);
    if (!content_encoding) {
        int fast_candidate = !c->is_h2 && !c->tls && !c->fake && !is_head &&
                             gw_template_ok &&
                             !site->early_hints && c->req.keep_alive &&
                             c->req_id[0] && strlen(c->req_id) == 16 &&
                             entry->data && entry->stat.size < 4096 &&
                             c->req.wire_len && c->req.wire_len == c->in.len;
        size_t fast_reqid_off = 0;
        c->entry = entry;
        c->file_off = 0;
        c->file_rem = is_head ? 0 : (uint64_t)entry->stat.size;
        c->state = 2;
        buffer_append(&c->out, entry->header, entry->header_len);
        if (c->cache && c->cache->cache_max_age)
            buffer_printf(&c->out, "Cache-Control: public, max-age=%u\r\n",
                          c->cache->cache_max_age);
        if (site->dict_rule_count) {
            /* Use-As-Dictionary on dictionary resources and Link on targets
             * (also ensures the dictionary default Cache-Control is only
             * emitted when cache_max_age is unset). */
            append_dict_link_and_uad(c);
        }
        if (!site->dict_rule_count && !site->quic_listen_count &&
            site_vary_accept_encoding(site)) {
            char tail[224];
            int tn = snprintf(tail, sizeof(tail),
                              "Accept-Ranges: bytes\r\n"
                              "Vary: Accept-Encoding\r\n"
                              "Date: %s\r\n"
                              "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                              http_date_now(),
                              c->req_id[0] ? c->req_id : "-",
                              c->req.keep_alive ? "keep-alive" : "close");
            if (tn > 0 && (size_t)tn < sizeof(tail))
                buffer_append(&c->out, tail, (size_t)tn);
            else {
                buffer_puts(&c->out, "Accept-Ranges: bytes\r\n");
                append_static_vary(c);
                buffer_printf(&c->out, "Date: %s\r\n", http_date_now());
                buffer_printf(&c->out, "X-Request-Id: %s\r\n",
                              c->req_id[0] ? c->req_id : "-");
                buffer_puts(&c->out,
                            c->req.keep_alive
                                ? "Connection: keep-alive\r\n\r\n"
                                : "Connection: close\r\n\r\n");
            }
        } else {
            buffer_puts(&c->out, "Accept-Ranges: bytes\r\n");
            append_static_vary(c);
            append_alt_svc(c);
            buffer_printf(&c->out, "Date: %s\r\n", http_date_now());
            buffer_printf(&c->out, "X-Request-Id: %s\r\n",
                          c->req_id[0] ? c->req_id : "-");
            buffer_puts(&c->out,
                        c->req.keep_alive
                            ? "Connection: keep-alive\r\n\r\n"
                            : "Connection: close\r\n\r\n");
        }
        if (entry->data) {
            if (is_head) {
                c->file_off = entry->stat.size;
            } else if (!c->is_h2 && !c->tls && !c->fake &&
                       entry->stat.size >= 4096 &&
                       c->site->resp_body_replace_count == 0) {
                /* Keep the cached body in place and send it with writev()
                 * alongside the small header buffer (no per-request copy). */
                c->mem_body = entry->data;
                c->mem_body_len = (size_t)entry->stat.size;
                c->mem_body_off = 0;
            } else {
                buffer_append(&c->out, entry->data, entry->stat.size);
            }
        } else {
            if (is_head) {
                c->file_off = entry->stat.size;
                c->file_rem = 0;
            }
        }
        if (fast_candidate && gw_resp_xform) {
            /* Bake the static response-header transform into the template
             * once so keep-alive requests reuse it with just the request-id
             * patch.  conn_update() will skip re-applying it. */
            gateway_filter_response(c);
        }
        if (fast_candidate) {
            const char *rid = "X-Request-Id: ";
            size_t hlen = c->out.len, hdr_end = hlen, k;
            int found = 0;
            for (k = 0; k + 3 < hlen; k++) {
                if (c->out.data[k] == '\r' && c->out.data[k + 1] == '\n' &&
                    c->out.data[k + 2] == '\r' && c->out.data[k + 3] == '\n') {
                    hdr_end = k + 4;
                    break;
                }
            }
            for (k = 0; k + 14 + 16 <= hdr_end; k++) {
                if (memcmp(c->out.data + k, rid, 14) == 0) {
                    fast_reqid_off = k + 14;
                    found = 1;
                    break;
                }
            }
            if (!found) fast_candidate = 0;
        }
        if (fast_candidate && !c->closing) {
            size_t di = 0;
            for (size_t k = 0; k + 29 + 6 <= c->out.len; k++) {
                if (memcmp(c->out.data + k, "\r\nDate: ", 8) == 0 &&
                    k + 8 + 29 <= c->out.len) {
                    di = k + 8;
                    break;
                }
            }
            c->fast_date_off = di;
            c->fast_entry = entry;
            c->fast_data = entry->data;
            c->fast_size = (size_t)entry->stat.size;
            c->fast_path_hash = path_hash64(fs);
            c->fast_site = site;
            snprintf(c->fast_etag, sizeof(c->fast_etag), "%s", entry->etag);
            snprintf(c->fast_api_key_id, sizeof(c->fast_api_key_id), "%s",
                     c->api_key_id);
            c->fast_len = c->out.len;
            c->fast_reqid_off = fast_reqid_off;
            c->fast_valid = 0;
        }
        c->ctl_status = 200;
        c->ctl_bytes = is_head ? 0 : (uint64_t)entry->stat.size;
        conn_update(c);
        if (fast_candidate && !c->closing && c->state == 0 &&
            c->out.len == 0 && c->out.data)
            c->fast_valid = 1;
        return 1;
    }

    /* Encoded 200 response. */
    {
        char date[30];
        http_format_date(mtime_out, date);
        c->state = 2;
        buffer_printf(&c->out,
            "HTTP/1.1 200 OK\r\n"
            "Date: %s\r\n"
            "Content-Type: %s\r\n"
            "Content-Length: %llu\r\n"
            "Content-Encoding: %s\r\n",
            http_date_now(), http_mime(fs), (unsigned long long)rep_size,
            content_encoding);
        append_static_vary(c);
        buffer_printf(&c->out, "ETag: %s\r\nLast-Modified: %s\r\n", vetag, date);
        if (c->cache && c->cache->cache_max_age)
            buffer_printf(&c->out, "Cache-Control: public, max-age=%u\r\n",
                          c->cache->cache_max_age);
        append_dict_link_and_uad(c);
        append_alt_svc(c);
        buffer_printf(&c->out, "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                      c->req_id[0] ? c->req_id : "-",
                      c->req.keep_alive ? "keep-alive" : "close");

        if (is_head || rep_data) {
            if (!is_head && rep_size)
                buffer_append(&c->out, rep_data, rep_size);
            if (sidecar) { cache_release(c->cache, sidecar); sidecar = NULL; }
            cache_release(c->cache, entry);
            c->entry = NULL;
            c->file_off = 0;
            c->file_rem = 0;
        } else {
            /* Large sidecar streaming through rep file fd. */
            c->entry = sidecar;
            sidecar = NULL;
            c->file_off = 0;
            c->file_rem = (uint64_t)rep_size;
            cache_release(c->cache, entry);
        }
        c->ctl_status = 200;
        c->ctl_bytes = is_head ? 0 : (uint64_t)rep_size;
        conn_update(c);
        return 1;
    }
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
/* Ensure a request ID exists: honor a client-supplied X-Request-Id
 * (collected during HTTP parsing), otherwise generate a unique one. */
static void ensure_req_id(Conn *c) {
    if (!c->req_id[0] && c->req.x_request_id.p)
        (void)req_id_adopt(c, c->req.x_request_id.p,
                           c->req.x_request_id.n);
    if (!c->req_id[0]) {
        mf_req_id(c->req_id);
        if (mf_log_get_level() >= MF_LOG_DEBUG) {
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

enum { MF_BUILTIN_NONE = 0, MF_BUILTIN_HEALTH = 1, MF_BUILTIN_METRICS = 2 };

static int builtin_endpoint_path(const Site *site, const char *path) {
    if (!site || !path) return MF_BUILTIN_NONE;
    if (site->health_path[0] && !strcmp(site->health_path, path))
        return MF_BUILTIN_HEALTH;
    if (site->metrics_path[0] && !strcmp(site->metrics_path, path))
        return MF_BUILTIN_METRICS;
    return MF_BUILTIN_NONE;
}

static void metrics_label_escape(Buffer *b, const char *s) {
    if (!s) return;
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '\\' || ch == '"') {
            char esc[2];
            esc[0] = '\\';
            esc[1] = (char)ch;
            buffer_append(b, esc, 2);
        } else if (ch == '\n') {
            buffer_puts(b, "\\n");
        } else {
            char one = (char)ch;
            buffer_append(b, &one, 1);
        }
    }
}

static void metrics_site_labels(Buffer *b, unsigned idx, const Site *site) {
    const char *nm = "";
    unsigned k;
    for (k = 0; site && k < site->name_count && k < MF_MAX_NAMES; k++) {
        if (site->names[k].name[0]) {
            nm = site->names[k].name;
            break;
        }
    }
    buffer_printf(b, "site=\"%u\",server_name=\"", idx);
    metrics_label_escape(b, nm);
    buffer_puts(b, "\"");
}

static void builtin_site_stats(unsigned idx, uint64_t *req, uint64_t *e4,
                               uint64_t *e5, uint64_t *bytes,
                               uint32_t *active, unsigned *state) {
    if (mf_ctl && idx < cfg.site_count) {
        *req = __atomic_load_n(&mf_ctl->sites[idx].requests, __ATOMIC_RELAXED);
        *e4 = __atomic_load_n(&mf_ctl->sites[idx].err_4xx, __ATOMIC_RELAXED);
        *e5 = __atomic_load_n(&mf_ctl->sites[idx].err_5xx, __ATOMIC_RELAXED);
        *bytes = __atomic_load_n(&mf_ctl->sites[idx].bytes_out, __ATOMIC_RELAXED);
        *active = __atomic_load_n(&mf_ctl->sites[idx].active, __ATOMIC_RELAXED);
        *state = __atomic_load_n(&mf_ctl->sites[idx].state, __ATOMIC_ACQUIRE);
        if (*state > MF_SITE_DRAINING) *state = MF_SITE_RUNNING;
    } else {
        *req = *e4 = *e5 = *bytes = 0;
        *active = 0;
        *state = MF_SITE_RUNNING;
    }
}

/* Built-in health JSON and Prometheus text endpoints (configured per site). */
static void serve_builtin_endpoint(Conn *c, int kind) {
    int is_head = slice_ieq(c->req.method, "HEAD");
    unsigned site_idx;
    if (!c || !c->site) return;
    if (!is_head && !slice_ieq(c->req.method, "GET")) {
        send_error(c, 405);
        return;
    }
    site_idx = (unsigned)(c->site - cfg.sites);
    if (kind == MF_BUILTIN_HEALTH) {
        uint64_t req, e4, e5, bytes;
        uint32_t active;
        unsigned state;
        char body[160];
        const char *sname;
        int ok, blen;
        builtin_site_stats(site_idx, &req, &e4, &e5, &bytes, &active, &state);
        ok = (state == MF_SITE_RUNNING);
        sname = mf_site_state_name((SiteState)state);
        if (!sname || sname[0] == '?') sname = "running";
        blen = snprintf(body, sizeof(body),
                        "{\"status\":\"%s\",\"state\":\"%s\"}\n",
                        ok ? "ok" : "unavailable", sname);
        if (blen < 0) blen = 0;
        if ((size_t)blen >= sizeof(body)) blen = (int)sizeof(body) - 1;
        conn_out_reset(c);
        buffer_printf(&c->out,
                      "HTTP/1.1 %d %s\r\nDate: %s\r\n"
                      "Content-Type: application/json\r\n"
                      "Cache-Control: no-store\r\n"
                      "Content-Length: %d\r\n"
                      "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                      ok ? 200 : 503, status_text(ok ? 200 : 503),
                      http_date_now(), blen,
                      c->req_id[0] ? c->req_id : "-",
                      c->req.keep_alive ? "keep-alive" : "close");
        if (!is_head) buffer_append(&c->out, body, (size_t)blen);
        c->ctl_status = ok ? 200 : 503;
        c->ctl_bytes = is_head ? 0 : (uint64_t)blen;
    } else {
        Buffer body = {0};
        unsigned i;
        unsigned workers = cfg.workers;
        uint64_t uptime_s = 0;
        if (mf_ctl) {
            uint64_t now = now_ms();
            uint64_t boot = __atomic_load_n(&mf_ctl->boot_ms, __ATOMIC_RELAXED);
            uint32_t wc = __atomic_load_n(&mf_ctl->worker_count, __ATOMIC_RELAXED);
            if (now > boot) uptime_s = (now - boot) / 1000u;
            if (wc) workers = wc;
        }
        buffer_puts(&body, "# HELP minnow_up Whether Minnow is serving.\n"
                           "# TYPE minnow_up gauge\nminnow_up 1\n");
        buffer_printf(&body,
                      "# HELP minnow_uptime_seconds Process uptime in seconds.\n"
                      "# TYPE minnow_uptime_seconds gauge\n"
                      "minnow_uptime_seconds %llu\n"
                      "# HELP minnow_workers Active worker processes.\n"
                      "# TYPE minnow_workers gauge\nminnow_workers %u\n"
                      "# HELP minnow_build_info Build information.\n"
                      "# TYPE minnow_build_info gauge\n"
                      "minnow_build_info{version=\"" MF_VERSION "\"} 1\n"
                      "# HELP minnow_requests_total Completed HTTP requests.\n"
                      "# TYPE minnow_requests_total counter\n",
                      (unsigned long long)uptime_s, workers);
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_requests_total{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %llu\n", (unsigned long long)req);
        }
        buffer_puts(&body,
                    "# HELP minnow_requests_4xx_total Completed 4xx responses.\n"
                    "# TYPE minnow_requests_4xx_total counter\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_requests_4xx_total{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %llu\n", (unsigned long long)e4);
        }
        buffer_puts(&body,
                    "# HELP minnow_requests_5xx_total Completed 5xx responses.\n"
                    "# TYPE minnow_requests_5xx_total counter\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_requests_5xx_total{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %llu\n", (unsigned long long)e5);
        }
        buffer_puts(&body,
                    "# HELP minnow_bytes_sent_total Response body bytes sent.\n"
                    "# TYPE minnow_bytes_sent_total counter\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_bytes_sent_total{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %llu\n", (unsigned long long)bytes);
        }
        buffer_puts(&body,
                    "# HELP minnow_active_connections Open connections per site.\n"
                    "# TYPE minnow_active_connections gauge\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_active_connections{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %u\n", active);
        }
        buffer_puts(&body,
                    "# HELP minnow_site_state Site state: 0 running, 1 paused, 2 draining.\n"
                    "# TYPE minnow_site_state gauge\n");
        for (i = 0; i < cfg.site_count; i++) {
            const Site *site = &cfg.sites[i];
            uint64_t req, e4, e5, bytes;
            uint32_t active;
            unsigned state;
            builtin_site_stats(i, &req, &e4, &e5, &bytes, &active, &state);
            buffer_puts(&body, "minnow_site_state{");
            metrics_site_labels(&body, i, site);
            buffer_printf(&body, "} %u\n", state);
        }
        conn_out_reset(c);
        buffer_printf(&c->out,
                      "HTTP/1.1 200 OK\r\nDate: %s\r\n"
                      "Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n"
                      "Cache-Control: no-store\r\n"
                      "Content-Length: %zu\r\n"
                      "X-Request-Id: %s\r\nConnection: %s\r\n\r\n",
                      http_date_now(), body.len,
                      c->req_id[0] ? c->req_id : "-",
                      c->req.keep_alive ? "keep-alive" : "close");
        if (!is_head) buffer_append(&c->out, body.data ? body.data : "",
                                    body.len);
        c->ctl_status = 200;
        c->ctl_bytes = is_head ? 0 : (uint64_t)body.len;
        buffer_free(&body);
    }
    c->state = 2;
    c->gw_resp_filtered = 1; /* observability responses bypass transforms */
    dl_clear(c);
    if (!c->fake) conn_update(c);
}

static void dispatch_request(Conn *c) {
    /* Assign a unique request ID for tracing (honors a client-supplied
     * X-Request-Id). */
    c->req_start_us = now_us();
    gateway_reset_request(c);
    ensure_req_id(c);
    Slice query = {NULL, 0};
    Route *route;
    int r = http_decode_path(c->req.target, c->path, sizeof(c->path), &query);

    /* Name-based vhost routing: resolve the server block from
     * the Host header. HTTP/1.0 requests may omit Host, which is fine:
     * pick_site falls back to the default_server / first site.
     * Single-site listeners can skip Host normalization unless strict_host
     * is enabled. */
    {
        char buf[MF_NAME_LEN];
        Slice host = c->req.host;
        const Listener *ln = &listeners[c->listener];
        const Site *picked = NULL;
        Slice norm = {NULL, 0};
        int single = ln->site_mask && !(ln->site_mask & (ln->site_mask - 1));
        if (single) {
            unsigned idx = ln->default_site;
            if (!(ln->site_mask & ((uint64_t)1 << idx))) idx = ln->first_site;
            picked = &cfg.sites[idx];
        }
        if (!single || (picked && picked->strict_host)) {
            const char *colon = memchr(host.p, ':', host.n);
            size_t n = colon ? (size_t)(colon - host.p) : host.n;
            size_t cap = sizeof(buf) - 1, i;
            if (n > cap) n = cap;
            for (i = 0; i < n; i++) {
                char ch = host.p[i];
                if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
                buf[i] = ch;
            }
            buf[n] = 0;
            norm.p = buf;
            norm.n = n;
            if (!single)
                picked = pick_site(ln, norm, c->tls ? c->site : NULL);
        }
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
    /* Built-in health/metrics endpoints bypass pause/redirect but still run
     * through API gateway rules below. */
    {
        int bep = r ? MF_BUILTIN_NONE
                    : builtin_endpoint_path(c->site, c->path);
        if (!bep) {
            /* Runtime control: a paused or draining site answers NEW requests
             * with 503 + Retry-After. Established connections, WebSocket
             * tunnels and the cache all survive. */
            int state = mf_site_state((unsigned)(c->site - cfg.sites));
            if (state == MF_SITE_PAUSED || state == MF_SITE_DRAINING) {
                send_error(c, 503);
                conn_update(c);
                return;
            }
            /* HTTP to HTTPS redirect (config directive 'redirect'). Applied
             * after the site block is resolved so per-server redirect URLs
             * work. */
            if (c->site->redirect_line > 0 && c->site->redirect_url[0]) {
                send_redirect(c, c->site->redirect_url);
                return;
            }
        }
        /* API gateway: API key auth, rate limits, request signing and request
         * header transformations run before path-error responses or routing so
         * unauthenticated/tampered requests cannot probe path decoding first. */
        if (c->site->api_auth || c->site->rate_limit_count ||
            c->site->request_signing || c->site->req_header_set_count ||
            c->site->req_header_remove_count) {
            if (gateway_apply_request(c, c->in.data, c->req.header_len)) return;
        }
        if (r) {
            send_error(c, r);
            conn_update(c);
            return;
        }
        if (bep) {
            serve_builtin_endpoint(c, bep);
            return;
        }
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
    if (c->site->early_hints && !c->is_h2 && (!route || route->type != ROUTE_WS)) {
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
    if (c->is_h2 && c->site->early_hints && (!route || route->type != ROUTE_WS))
        h2_emit_early_hints(c);
    if (!route) {
        serve_static(c);
        gateway_filter_response(c);
        return;
    }
    {
        const char *raw_headers = c->gw_req_headers_active
                                      ? c->gw_req_headers.data : c->in.data;
        HttpRequest req2 = c->req;
        if (c->gw_req_headers_active)
            req2.header_len = c->gw_req_headers.len;
    if (route->type == ROUTE_WS) {
        int status = 0;
        if (c->is_h2) { send_error(c, 400); conn_update(c); return; }
        size_t consumed = c->req.wire_len ? c->req.wire_len
                                            : (c->req.header_len + c->req.body_len);
        c->ws = ws_create(route, &req2, raw_headers, c->client,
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
    c->backend = backend_create(route->type, route, &req2, raw_headers,
                                c->client, c->local_addr, actual_port,
                                c->path, &c->client_io);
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
}

/* ---------- TLS client pumps ---------- */

/* MfClient.write/read callbacks handed to streaming backends and WebSocket
 * tunnels. They are the only way those modules move client bytes; TLS
 * connections therefore cannot be bypassed with a raw write/read on the fd. */
static ssize_t client_write_cb(void *ctx, const void *data, size_t len) {
    Conn *c = (Conn *)ctx;
    if (!c) return -1;
    if (c->is_h2) return h2_client_write_cb(c, data, len);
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
        if (MF_UNLIKELY(n == 0)) {
            c->sock_eof = 1;
            if (mf_tls_feed_eof(c->tls)) return -1;
            return 0;
        }
        if (errno == EINTR) continue;
        if (MF_LIKELY(errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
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
            if (!c->site->http2) { conn_close(c); return; }
            if (!c->h2s) h2_session_start(c);
        }
    }
}

/* ---------- read pump ---------- */

/* Send interim 100 Continue without changing request state; unsent tail (if
 * socket backpressured) stays in c->early and is prepended to the final reply. */
static void send_interim_100(Conn *c) {
    static const char msg[] = "HTTP/1.1 100 Continue\r\n\r\n";
    size_t off = 0, mlen = sizeof(msg) - 1;
    c->sent_100_continue = 1;
    if (buffer_append(&c->early, msg, mlen)) return;
    while (off < c->early.len) {
        if (c->tls) {
            int w = mf_tls_write(c->tls, c->early.data + off, c->early.len - off);
            if (w > 0) { off += (size_t)w; continue; }
            if (w == 0) break;
            return; /* leftover handled by response write pump */
        } else {
            ssize_t w = write(c->fd, c->early.data + off, c->early.len - off);
            if (w > 0) { off += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            return;
        }
    }
    if (off) {
        memmove(c->early.data, c->early.data + off, c->early.len - off);
        c->early.len -= off;
    }
}

static int parse_and_dispatch(Conn *c) {
    if (c->is_h2) {
        h2_feed_from_c_in(c);
        return 0;
    }
    gateway_reset_request(c);
    int r = http_parse(&c->req, c->in.data, c->in.len, c->site->max_header,
                       c->site->max_body);
    if (r == 1) { /* need more data: emit 100 Continue if headers complete */
        if (c->req.header_len > 0 && !c->body_deadline_armed && !c->is_h2) {
            c->body_deadline_armed = 1;
            dl_set(c, now_ms() +
                       (uint64_t)(c->site ? c->site->body_timeout : 60u) *
                           1000u);
        }
        if (c->req.expect_continue && !c->sent_100_continue &&
            !c->is_h2 && c->req.header_len > 0) {
            send_interim_100(c);
        }
        return 1;
    }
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
/* ---------- HTTP/2 stream multiplexer & wire bridge (RFC 9113) ----------
 *
 * A per-connection H2Session owns the inbound frame buffer, outbound wire
 * queue, HPACK compression contexts (shared across streams per connection),
 * flow-control windows and a bounded stream table. Peer streams are
 * assembled (HEADERS + CONTINUATION + DATA, enforcing END_STREAM and
 * content-length rules) into READY requests and executed one at a time
 * through the existing dispatch_request()/cache/proxy/FastCGI/SSE paths.
 * Responses generated on the active stream are serialized into HTTP/2
 * HEADERS (+ CONTINUATION) and flow-controlled DATA frames. Stream-level
 * errors reset only that stream; connection-level errors send GOAWAY and
 * close once written. Idle/concurrent stream slots are bounded and freed
 * deterministically.
 */

#define H2_MAX_HDR_FIELDS     128
#define H2_DEFAULT_STREAMS    128
#define H2_MAX_STREAM_SLOTS   1024
#define H2_REFUSED_SLACK      16
#define H2_MAX_RST_PER_WINDOW 64u
#define H2_RST_WINDOW_MS      10000u
#define H2_MAX_BODY_QUEUE     (512u * 1024u)
#define H2_MAX_RAW_HDR_BLOCK  (256u * 1024u)
#define H2_MAX_HDR_FRAGMENTS  1024u

#define H2ST_HEADERS 0
#define H2ST_BODY    1
#define H2ST_READY   2
#define H2ST_ACTIVE  3
#define H2ST_TUNNEL  4

struct H2Stream {
    int used;
    uint32_t id;
    int state;
    int refused;             /* over concurrent limit / server stopping */
    int trailers;            /* current header block is trailer section */
    int end_stream;          /* END_STREAM received from peer */
    int headers_done;        /* initial header block decoded */
    HHeader *hdrs;
    size_t hdr_count;
    Buffer hdr_block;        /* accumulated HEADERS/CONTINUATION octets */
    unsigned hdr_fragments;
    int has_content_length;
    uint64_t content_length;
    Buffer body;             /* request DATA octets */
    int64_t send_window;     /* server -> client stream window */
    int64_t recv_window;     /* client -> server stream window */
    int is_ws;               /* RFC 8441 Extended CONNECT websocket tunnel */
    int urgency;             /* RFC 9218 urgency 0..7 (default 3) */
    int incremental;         /* RFC 9218 incremental flag */
    WsTunnel *ws;            /* active Extended CONNECT tunnel */
    MfClient ws_io;          /* sink/source callbacks handed to WsTunnel */
    int ws_ep_done;
    int ws_head_sent;        /* :status 200 HEADERS sent to client */
    int ws_done;             /* tunnel closed; flush then close stream */
    int end_sent;            /* END_STREAM sent on WS stream */
    int64_t recv_withheld;   /* WINDOW_UPDATE octets withheld for backpressure */
    Buffer out_body;         /* WS outbound bytes pending flow windows */
    size_t out_body_off;
    Buffer trailers_raw;     /* HTTP/1-style trailer lines for proxy upstream */
    Conn *conn;              /* owning connection for callbacks */
    /* Per-stream request/response execution state (one rc Conn per active stream). */
    Conn *rc;                /* per-stream request context (NULL when idle) */
    int resp_started;       /* response HEADERS emitted */
    int active_eof;         /* static response body fully queued */
    int active_body_done;   /* body fully queued to DATA frames */
    int sse_hdr_sent;       /* streaming response head emitted */
    size_t body_sent;       /* DATA octets framed for this stream */
    Buffer active_body;
    size_t active_body_off;
    Buffer sse_buf;
};

struct H2Session {
    H2Conn *fr;              /* frame/SETTINGS/flow state + HPACK contexts */
    Buffer in;               /* inbound h2 octets (already decrypted) */
    size_t in_off;
    Buffer out;              /* outbound wire bytes (101 + frames) */
    size_t out_off;
    H2Stream *slots;
    size_t slot_cap;
    unsigned open_count;     /* used slots */
    size_t max_concurrent;   /* advertised peer-initiated stream cap */
    uint32_t last_stream_id; /* highest peer-initiated stream id seen */
    uint32_t cont_stream_id; /* expected CONTINUATION stream id (0 = none) */
    H2Stream *cont_st;
    int preface_done;        /* client 24-byte preface consumed */
    int goaway_peer;         /* peer sent GOAWAY */
    int close_after_flush;   /* GOAWAY sent or fatal close pending */
    int end_sent;            /* active stream END_STREAM emitted */
    int run_again;           /* READY streams remain for next tick */
    struct {
        int used;
        uint32_t id;
        int urgency;
        int incremental;
    } pending_prio[16];

    /* Abuse counters */
    unsigned rst_count;
    uint64_t rst_window_start;
};

static int h2_flush_socket(Conn *c);
static int h2_flush_socket_impl(Conn *c);
static int h2_parse_priority_value(const char *v, size_t n, int *urgency,
                                   int *incremental);
static void h2_pending_prio_set(H2Session *s, uint32_t id, int urgency,
                                int incremental);
static int h2_pending_prio_take(H2Session *s, uint32_t id, int *urgency,
                                int *incremental);
static void h2_pump_active_body(Conn *c);
static void h2_drive_active(Conn *c);

static HpackField h2_mkfield(const char *n, size_t nl, const char *v, size_t vl,
                             int no_index) {
    HpackField f;
    f.name = n; f.name_len = nl;
    f.value = v; f.value_len = vl;
    f.no_index = no_index;
    return f;
}

static HpackField h2_mkcstr(const char *n, const char *v, int no_index) {
    return h2_mkfield(n, strlen(n), v, strlen(v), no_index);
}

/* Frees a per-stream HTTP/2 request context into the epoll-batch reap list
 * (it may still be referenced by a pending backend event in this batch). */
static void h2_free_rc(Conn *rc) {
    if (!rc || rc->closing) return;
    rc->closing = 1;
    dl_clear(rc);
    backend_ep_detach(rc);
    if (rc->backend) { backend_destroy(rc->backend); rc->backend = NULL; }
    if (rc->entry) { cache_release(rc->cache, rc->entry); rc->entry = NULL; }
    if (rc->ws) { ws_destroy(rc->ws); rc->ws = NULL; }
    if (rc->tls) { mf_tls_conn_destroy(rc->tls); rc->tls = NULL; }
    buffer_free(&rc->in);
    buffer_free(&rc->out);
    buffer_free(&rc->early);
    buffer_free(&rc->gw_req_headers);
    rc->dl_next = reap_head;
    reap_head = rc;
}

static void h2_stream_free_fields(H2Stream *st) {
    if (!st) return;
    if (st->rc) { h2_free_rc(st->rc); st->rc = NULL; }
    hpack_headers_free(st->hdrs, st->hdr_count);
    free(st->hdrs);
    st->hdrs = NULL;
    st->hdr_count = 0;
    buffer_free(&st->hdr_block);
    buffer_free(&st->body);
    buffer_free(&st->out_body);
    buffer_free(&st->trailers_raw);
    buffer_free(&st->active_body);
    buffer_free(&st->sse_buf);
    if (st->ws) {
        if (st->conn && st->ws_ep_done)
            epoll_ctl(ep_fd, EPOLL_CTL_DEL, ws_fd(st->ws), NULL);
        ws_destroy(st->ws); /* closes backend fd (removes epoll interest) */
        st->ws = NULL;
    }
    memset(st, 0, sizeof(*st));
}

static void h2_release_stream(Conn *c, H2Stream *st) {
    H2Session *s = c->h2s;
    if (!st || !st->used) return;
    if (s->cont_st == st) { s->cont_st = NULL; s->cont_stream_id = 0; }
    h2_stream_free_fields(st);
    if (s->open_count) s->open_count--;
}

static void h2_session_destroy(H2Session *s) {
    size_t i;
    if (!s) return;
    if (s->slots) {
        for (i = 0; i < s->slot_cap; i++)
            if (s->slots[i].used) h2_stream_free_fields(&s->slots[i]);
    }
    free(s->slots);
    if (s->fr) http2_conn_destroy(s->fr);
    buffer_free(&s->in);
    buffer_free(&s->out);
    free(s);
}

static H2Session *h2_session_alloc(Conn *c, const char *raw_pre, size_t raw_len) {
    H2Session *s;
    unsigned cfg_max;
    size_t want_cap;
    uint16_t ids[4];
    uint32_t vals[4];
    size_t mhl;
    if (!c || !c->site || !c->site->http2) return NULL;
    s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->fr = http2_conn_create(0, 0);
    if (!s->fr) { h2_session_destroy(s); return NULL; }
    cfg_max = c->site->http2_max_streams ? c->site->http2_max_streams
                                        : H2_DEFAULT_STREAMS;
    s->max_concurrent = cfg_max > H2_MAX_STREAM_SLOTS ? H2_MAX_STREAM_SLOTS
                                                      : cfg_max;
    want_cap = s->max_concurrent + H2_REFUSED_SLACK;
    if (want_cap > H2_MAX_STREAM_SLOTS + H2_REFUSED_SLACK)
        want_cap = H2_MAX_STREAM_SLOTS + H2_REFUSED_SLACK;
    s->slot_cap = want_cap;
    s->slots = calloc(s->slot_cap, sizeof(H2Stream));
    if (!s->slots) { h2_session_destroy(s); return NULL; }
    s->fr->max_streams = (unsigned)s->max_concurrent;
    mhl = c->site->http2_max_header_list ? c->site->http2_max_header_list
                                         : (size_t)s->fr->max_header_list;
    if (mhl > 0xffffffffu) mhl = 0xffffffffu;
    ids[0] = H2_SETTINGS_MAX_CONCURRENT_STREAMS;
    vals[0] = (uint32_t)s->max_concurrent;
    ids[1] = H2_SETTINGS_HEADER_TABLE_SIZE;
    vals[1] = 4096;
    ids[2] = H2_SETTINGS_MAX_HEADER_LIST_SIZE;
    vals[2] = (uint32_t)mhl;
    ids[3] = H2_SETTINGS_ENABLE_CONNECT_PROTOCOL;
    vals[3] = 1;
    if (raw_pre && raw_len && buffer_append(&s->out, raw_pre, raw_len)) {
        h2_session_destroy(s);
        return NULL;
    }
    /* Connection preface from server = SETTINGS frame (RFC 9113 §3.4). */
    if (http2_pack_settings(&s->out, ids, vals, 4)) {
        h2_session_destroy(s);
        return NULL;
    }
    return s;
}

static void h2_session_start(Conn *c) {
    H2Session *s;
    if (c->h2s) return;
    s = h2_session_alloc(c, NULL, 0);
    if (!s) { conn_close(c); return; }
    c->h2s = s;
    c->is_h2 = 1;
    c->state = 0;
    c->parsed = 0;
}

static H2Stream *h2_find_stream(H2Session *s, uint32_t id) {
    size_t i;
    if (!id || !s) return NULL;
    for (i = 0; i < s->slot_cap; i++)
        if (s->slots[i].used && s->slots[i].id == id) return &s->slots[i];
    return NULL;
}

static H2Stream *h2_alloc_stream(Conn *c, uint32_t id) {
    H2Session *s = c->h2s;
    size_t i;
    for (i = 0; i < s->slot_cap; i++) {
        H2Stream *st = &s->slots[i];
        if (st->used) continue;
        memset(st, 0, sizeof(*st));
        st->used = 1;
        st->id = id;
        st->state = H2ST_HEADERS;
        st->send_window = (int64_t)s->fr->peer_initial_window_size;
        st->recv_window = (int64_t)H2_DEFAULT_WINDOW_SIZE;
        st->urgency = 3;
        {
            int pu = 3, pi = 0;
            if (h2_pending_prio_take(s, id, &pu, &pi)) {
                st->urgency = pu;
                st->incremental = pi;
            }
        }
        s->open_count++;
        if (id > s->last_stream_id) s->last_stream_id = id;
        return st;
    }
    return NULL;
}

static void h2_send_goaway_close(Conn *c, uint32_t err_code) {
    H2Session *s = c->h2s;
    if (!s) return;
    mf_log(MF_LOG_DEBUG, "h2 GOAWAY err=%u last_stream=%u in_len=%zu in_off=%zu",
           err_code, s->last_stream_id, s->in.len, s->in_off);
    if (!s->close_after_flush) {
        http2_pack_goaway(&s->out, s->last_stream_id, err_code, NULL, 0);
        s->close_after_flush = 1;
    }
}

static void h2_send_rst_raw(H2Session *s, uint32_t stream_id, uint32_t code) {
    if (!stream_id || (stream_id & 0x80000000u)) return;
    http2_pack_rst_stream(&s->out, stream_id, code);
}

/* Resets the request state of a per-stream Conn (does not touch H2Session or
 * H2Stream state). The caller releases the stream separately. */
static void h2_reset_conn_request(Conn *c, int log_and_stat) {
    Backend *backend = c->backend;
    CacheEntry *entry = c->entry;
    if (log_and_stat && c->req_id[0]) {
        uint64_t lat_us = c->req_start_us ? now_us() - c->req_start_us : 0;
        mf_log_request(c->req_id, c->client, c->req.method, c->req.target,
                       "HTTP/2", c->ctl_status, c->ctl_bytes,
                       c->req.referer, c->req.user_agent,
                       c->site ? c->site->log_level : (unsigned)MF_LOG_INFO,
                       c->site ? c->site->log_format
                               : (unsigned)MF_LOG_FORMAT_COMMON,
                       lat_us);
    }
    if (log_and_stat && c->ctl_status) {
        mf_stat_request((unsigned)(c->site - cfg.sites), c->ctl_status,
                        c->ctl_bytes);
    }
    backend_ep_detach(c);
    c->backend = NULL;
    c->entry = NULL;
    if (backend) backend_destroy(backend);
    if (entry) cache_release(c->cache, entry);
    if (c->ws) { ws_destroy(c->ws); c->ws = NULL; }
    c->be_fd = -1;
    c->be_ep_done = 0;
    c->state = 0;
    c->closing = 0;
    c->req_id[0] = 0;
    c->req_start_us = 0;
    c->ctl_status = 0;
    c->ctl_bytes = 0;
    c->file_off = 0;
    c->file_rem = 0;
    c->mem_body = NULL;
    c->mem_body_len = 0;
    c->mem_body_off = 0;
    c->early.len = 0;
    c->in.len = 0;
    memset(&c->req, 0, sizeof(c->req));
}

/* Releases a request Conn and its stream. If log_and_stat is set the request
 * is logged/counted before cleanup. */
static void h2_finish_stream_ctx(Conn *rc, int log_and_stat) {
    H2Stream *st;
    Conn *pc;
    if (!rc) return;
    st = rc->h2_stream;
    pc = rc->h2_parent;
    if (st && log_and_stat && st->body_sent && rc->ctl_status)
        rc->ctl_bytes = (uint64_t)st->body_sent;
    h2_reset_conn_request(rc, log_and_stat);
    rc->h2_stream = NULL;
    if (st) st->rc = NULL;
    h2_free_rc(rc);
    if (st && pc && pc->h2s) h2_release_stream(pc, st);
}

static void h2_stream_error(Conn *c, H2Stream *st, uint32_t code) {
    H2Session *s = c->h2s;
    uint32_t id = st ? st->id : 0;
    if (st) {
        Conn *rc = st->rc;
        if (rc) {
            st->rc = NULL;
            rc->h2_stream = NULL;
            h2_reset_conn_request(rc, 0);
            h2_free_rc(rc);
        }
        h2_release_stream(c, st);
    }
    h2_send_rst_raw(s, id, code);
}

/* Emit a complete small response with status and END_STREAM on HEADERS
 * (used for pre-dispatch rejections so no DATA flow control is needed). */
static void h2_status_head_end_stream(Conn *c, H2Stream *st, int status) {
    H2Session *s = c->h2s;
    char sbuf[16];
    HpackField fields[2];
    int n = snprintf(sbuf, sizeof(sbuf), "%d", status);
    if (n < 0) n = 3;
    fields[0] = h2_mkfield(":status", 7, sbuf, (size_t)n, 0);
    fields[1] = h2_mkcstr("content-type", "text/plain; charset=utf-8", 0);
    http2_pack_headers(&s->fr->hpack_enc, &s->out, st->id, 1, fields, 2,
                       s->fr->peer_max_frame_size, 1);
}

static void h2_reject_preactive(Conn *c, H2Stream *st, int http_status,
                                uint32_t h2_code) {
    Conn *rc = st ? st->rc : NULL;
    if (rc) {
        st->rc = NULL;
        rc->h2_stream = NULL;
        h2_reset_conn_request(rc, 0);
        h2_free_rc(rc);
    }
    if (http_status) h2_status_head_end_stream(c, st, http_status);
    else h2_send_rst_raw(c->h2s, st->id, h2_code);
    h2_release_stream(c, st);
}

/* Pack HEADERS/CONTINUATION for fields, honoring pending HPACK table-size
 * updates triggered by peer SETTINGS_HEADER_TABLE_SIZE reductions. */
static int h2_pack_fields(H2Session *s, uint32_t stream_id, int end_stream,
                          const HpackField *fields, size_t count) {
    size_t max_frame = s->fr->peer_max_frame_size;
    if (!s->fr->enc_table_size_dirty)
        return http2_pack_headers(&s->fr->hpack_enc, &s->out, stream_id,
                                  end_stream, fields, count, max_frame, 1);
    {
        Buffer block = {0};
        size_t off = 0;
        int first = 1, rc = -1;
        if (max_frame < H2_DEFAULT_MAX_FRAME_SIZE)
            max_frame = H2_DEFAULT_MAX_FRAME_SIZE;
        if (hpack_encode_table_size(&block,
                                    hpack_table_max_size(&s->fr->hpack_enc)) ||
            hpack_encode(&block, &s->fr->hpack_enc, fields, count, 1)) {
            buffer_free(&block);
            return -1;
        }
        s->fr->enc_table_size_dirty = 0;
        while (first || off < block.len) {
            size_t n = block.len - off;
            uint8_t flags = 0;
            uint8_t type = first ? H2_FRAME_HEADERS : H2_FRAME_CONTINUATION;
            if (n > max_frame) n = max_frame;
            if (first && end_stream) flags |= H2_FLAG_END_STREAM;
            if (off + n == block.len) flags |= H2_FLAG_END_HEADERS;
            if (http2_pack_frame(&s->out, type, flags, stream_id,
                                 block.data ? block.data + off : NULL, n))
                goto done;
            off += n;
            first = 0;
        }
        rc = 0;
    done:
        buffer_free(&block);
        return rc;
    }
}

static int header_name_skipped_h2(Slice name) {
    return slice_ieq(name, "connection") || slice_ieq(name, "keep-alive") ||
           slice_ieq(name, "proxy-connection") || slice_ieq(name, "upgrade") ||
           slice_ieq(name, "transfer-encoding") || slice_ieq(name, "te") ||
           slice_ieq(name, "trailer");
}

/* Emit upstream HTTP/1-style response trailers as an HTTP/2 trailer HEADERS
 * section (with END_STREAM when end_stream != 0). Returns 1 when sent,
 * 0 when no trailers are present, -1 on allocation/pack failure. */
static int h2_emit_trailers(Conn *c, H2Stream *st, int end_stream) {
    H2Session *s = c ? c->h2s : NULL;
    const Buffer *tr = c ? backend_resp_trailers(c->backend) : NULL;
    HpackField fields[32];
    char names[32][64];
    size_t n = 0, pos = 0;
    if (!s || !st || !tr || !tr->len) return 0;
    while (pos < tr->len && n < 32) {
        const char *line = tr->data + pos;
        const char *nl = memchr(line, '\n', tr->len - pos);
        size_t llen, nlen, vlen, k;
        const char *colon, *v, *ve;
        if (!nl) break;
        llen = (size_t)(nl - line);
        pos += llen + 1;
        if (llen && line[llen - 1] == '\r') llen--;
        if (!llen) continue;
        colon = memchr(line, ':', llen);
        if (!colon || colon == line) continue;
        nlen = (size_t)(colon - line);
        if (nlen >= sizeof(names[0])) continue;
        for (k = 0; k < nlen; k++) {
            unsigned char ch = (unsigned char)line[k];
            if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32);
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                  strchr("!#$%&'*+-.^_`|~", (int)ch)))
                break;
            names[n][k] = (char)ch;
        }
        if (k != nlen) continue;
        names[n][nlen] = 0;
        {
            Slice nm = { names[n], nlen };
            if (nm.p[0] == ':' || header_name_skipped_h2(nm) ||
                slice_ieq(nm, "content-length") || slice_ieq(nm, "host"))
                continue;
        }
        v = colon + 1;
        ve = line + llen;
        while (v < ve && (*v == ' ' || *v == '\t')) v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        vlen = (size_t)(ve - v);
        fields[n].name = names[n];
        fields[n].name_len = nlen;
        fields[n].value = v;
        fields[n].value_len = vlen;
        fields[n].no_index = 0;
        n++;
    }
    if (!n) return 0;
    if (h2_pack_fields(s, st->id, end_stream, fields, n)) return -1;
    return 1;
}

/* Serialize an HTTP/1.1 response header block (without trailing body) into
 * HTTP/2 response HEADERS with a leading :status pseudo-header. */
static int h2_emit_http1_headers(Conn *c, const char *data, size_t hdr_len,
                                 int end_stream) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    HpackField fields[H2_MAX_HDR_FIELDS + 2];
    char lnames[H2_MAX_HDR_FIELDS][64];
    char status_str[16];
    HttpHeaderIter it;
    HttpRequest hr;
    Slice name, value;
    size_t n = 0, i;
    int status = 200, seen_xid = 0;
    const char *line_end = memchr(data, '\n', hdr_len);
    const char *sp = line_end ? memchr(data, ' ', (size_t)(line_end - data))
                              : NULL;
    if (sp && (size_t)(line_end - sp) >= 4 && sp[1] >= '0' && sp[1] <= '9' &&
        sp[2] >= '0' && sp[2] <= '9' && sp[3] >= '0' && sp[3] <= '9')
        status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
    c->ctl_status = status;
    n = (size_t)snprintf(status_str, sizeof(status_str), "%d", status);
    fields[0] = h2_mkfield(":status", 7, status_str, n, 0);
    n = 1;

    memset(&hr, 0, sizeof(hr));
    hr.header_len = hdr_len;
    http_header_iter_init(&hr, data, &it);
    while (http_header_next(&it, &name, &value) && n < H2_MAX_HDR_FIELDS) {
        if (header_name_skipped_h2(name)) continue;
        if (slice_ieq(name, "content-length")) continue; /* h2 frames delimit */
        if (slice_ieq(name, "x-request-id")) seen_xid = 1;
        if (name.n == 0 || name.n >= sizeof(lnames[0])) continue;
        for (i = 0; i < name.n; i++) {
            char ch = name.p[i];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            lnames[n - 1][i] = ch;
        }
        lnames[n - 1][name.n] = 0;
        fields[n] = h2_mkfield(lnames[n - 1], name.n,
                               value.p ? value.p : "", value.n,
                               slice_ieq(name, "set-cookie"));
        n++;
    }
    if (!seen_xid && c->req_id[0] && n < H2_MAX_HDR_FIELDS + 2) {
        size_t kl = strlen(c->req_id);
        fields[n++] = h2_mkfield("x-request-id", 11, c->req_id, kl, 0);
    }
    if (h2_pack_fields(s, st->id, end_stream, fields, n)) return -1;
    st->resp_started = 1;
    return 0;
}

/* Fast HTTP/2 static response path: emit HPACK HEADERS directly from known
 * cache metadata and keep the cached body for direct DATA framing, skipping
 * HTTP/1.1 response formatting/parsing and intermediate body copies. */
static int h2_serve_static_fast(Conn *c, CacheEntry *entry, int is_head) {
    H2Session *s;
    H2Stream *st;
    const Site *site;
    HpackField fields[16];
    size_t n = 0, body_len;
    char lm[30], ccbuf[48], altbuf[64];
    int end_stream;

    if (!c || !c->h2s || !c->h2_stream || !c->site || !entry ||
        !entry->data || c->fake)
        return 0;
    site = c->site;
    if (site->dict_rule_count || site->resp_header_set_count ||
        site->resp_header_remove_count || site->resp_body_replace_count)
        return 0;
    s = c->h2s;
    st = c->h2_stream;
    if (st->resp_started) return 0;
    body_len = (size_t)entry->stat.size;
    fields[n++] = h2_mkcstr(":status", "200", 0);
    fields[n++] = h2_mkcstr("date", http_date_now(), 0);
    fields[n++] = h2_mkcstr("content-type", http_mime(entry->path), 0);
    fields[n++] = h2_mkcstr("etag", entry->etag, 0);
    http_format_date(entry->stat.mtime_sec, lm);
    fields[n++] = h2_mkcstr("last-modified", lm, 0);
    fields[n++] = h2_mkcstr("accept-ranges", "bytes", 0);
    if (site_vary_accept_encoding(site))
        fields[n++] = h2_mkcstr("vary", "Accept-Encoding", 0);
    if (c->cache && c->cache->cache_max_age) {
        snprintf(ccbuf, sizeof(ccbuf), "public, max-age=%u",
                 c->cache->cache_max_age);
        fields[n++] = h2_mkcstr("cache-control", ccbuf, 0);
    }
    if (site->quic_listen_count) {
        snprintf(altbuf, sizeof(altbuf), "h3=\":%u\"; ma=86400",
                 (unsigned)site->quic_listen[0].port);
        fields[n++] = h2_mkcstr("alt-svc", altbuf, 0);
    }
    fields[n++] = h2_mkcstr("x-request-id",
                            c->req_id[0] ? c->req_id : "-", 0);
    end_stream = (is_head || body_len == 0);
    if (h2_pack_fields(s, st->id, end_stream, fields, n)) return -1;
    st->resp_started = 1;
    conn_out_reset(c);
    c->entry = entry;
    c->file_off = 0;
    c->file_rem = 0;
    c->state = 2;
    c->ctl_status = 200;
    st->active_eof = 0;
    st->active_body_done = 0;
    st->body_sent = 0;
    if (end_stream) {
        st->end_sent = 1;
        st->active_eof = 1;
        st->active_body_done = 1;
        c->mem_body = NULL;
        c->mem_body_len = 0;
        c->mem_body_off = 0;
        c->ctl_bytes = 0;
    } else {
        st->end_sent = 0;
        c->mem_body = entry->data;
        c->mem_body_len = body_len;
        c->mem_body_off = 0;
        c->ctl_bytes = body_len;
    }
    conn_update(c);
    return 1;
}

/* Emit flow-controlled DATA frames for a file-backed static body by reading
 * directly into the outbound frame buffer (kernel -> out buffer copy only). */
static void h2_pump_file_direct(Conn *c) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    if (!s || !st || st->end_sent || !c->entry || c->entry->data) return;
    while (c->file_rem > 0 && s->out.len < 256u * 1024u) {
        int64_t cw = (int64_t)s->fr->connection_window;
        int64_t sw = st->send_window;
        size_t n = (size_t)c->file_rem;
        ssize_t r;
        char *dst;
        if (cw <= 0 || sw <= 0) break;
        if (n > s->fr->peer_max_frame_size) n = s->fr->peer_max_frame_size;
        if ((int64_t)n > cw) n = (size_t)cw;
        if ((int64_t)n > sw) n = (size_t)sw;
        if (!n) break;
        if (buffer_reserve(&s->out, 9 + n)) break;
        dst = s->out.data + s->out.len;
        do {
            r = pread(c->entry->file, dst + 9, n, (off_t)c->file_off);
        } while (r < 0 && errno == EINTR);
        if (r <= 0) {
            if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            c->file_rem = 0;
            st->active_eof = 1;
            break;
        }
        {
            size_t rn = (size_t)r;
            uint32_t sid = st->id;
            dst[0] = (char)((rn >> 16) & 0xff);
            dst[1] = (char)((rn >> 8) & 0xff);
            dst[2] = (char)(rn & 0xff);
            dst[3] = H2_FRAME_DATA;
            dst[4] = 0;
            dst[5] = (char)((sid >> 24) & 0x7f);
            dst[6] = (char)((sid >> 16) & 0xff);
            dst[7] = (char)((sid >> 8) & 0xff);
            dst[8] = (char)(sid & 0xff);
            s->out.len += 9 + rn;
            s->out.data[s->out.len] = 0;
            c->file_off += (uint64_t)rn;
            c->file_rem -= (uint64_t)rn;
            s->fr->connection_window -= (uint32_t)rn;
            st->send_window -= (int64_t)rn;
            st->body_sent += rn;
        }
    }
    c->ctl_bytes = (uint64_t)st->body_sent;
    if (c->file_rem == 0) st->active_eof = 1;
    if (st->active_eof && c->file_rem == 0 && !st->end_sent) {
        if (http2_pack_frame(&s->out, H2_FRAME_DATA, H2_FLAG_END_STREAM,
                             st->id, NULL, 0) == 0) {
            st->end_sent = 1;
            st->active_body_done = 1;
        }
    }
    if (st->end_sent && c->file_rem == 0)
        h2_finish_stream_ctx(c, 1);
}

/* Emit flow-controlled DATA frames directly from c->mem_body (cached static
 * body) without copying into st->active_body first. */
static void h2_pump_mem_body(Conn *c) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    if (!s || !st || st->end_sent) return;
    while (c->mem_body_off < c->mem_body_len) {
        int64_t cw = (int64_t)s->fr->connection_window;
        int64_t sw = st->send_window;
        size_t avail = c->mem_body_len - c->mem_body_off;
        size_t n = avail;
        if (cw <= 0 || sw <= 0) break;
        if (s->out.len >= 256u * 1024u) break;
        if (n > s->fr->peer_max_frame_size) n = s->fr->peer_max_frame_size;
        if ((int64_t)n > cw) n = (size_t)cw;
        if ((int64_t)n > sw) n = (size_t)sw;
        if (http2_pack_frame(&s->out, H2_FRAME_DATA, 0, st->id,
                             c->mem_body + c->mem_body_off, n))
            break;
        c->mem_body_off += n;
        s->fr->connection_window -= (uint32_t)n;
        st->send_window -= (int64_t)n;
        st->body_sent += n;
    }
    c->ctl_bytes = (uint64_t)st->body_sent;
    if (c->mem_body_off >= c->mem_body_len) {
        if (!st->end_sent) {
            http2_pack_frame(&s->out, H2_FRAME_DATA, H2_FLAG_END_STREAM,
                             st->id, NULL, 0);
            st->end_sent = 1;
        }
        st->active_body_done = 1;
        st->active_eof = 1;
        c->ctl_bytes = (uint64_t)st->body_sent;
        h2_finish_stream_ctx(c, 1);
    }
}

/* Emit informational 103 Early Hints for the active HTTP/2 request. */
static void h2_emit_early_hints(Conn *c) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    HpackField fields[H2_MAX_HDR_FIELDS];
    size_t n = 1, i;
    if (!s || !st || c->is_h2 == 0) return;
    fields[0] = h2_mkcstr(":status", "103", 0);
    if (c->site->early_hint_count) {
        for (i = 0; i < c->site->early_hint_count && n < H2_MAX_HDR_FIELDS; i++)
            fields[n++] = h2_mkcstr("link", c->site->early_hint[i], 0);
    } else if (c->in.len > 0) {
        HttpRequest hr;
        HttpHeaderIter it;
        Slice nm, val;
        memset(&hr, 0, sizeof(hr));
        hr.header_len = c->req.header_len ? c->req.header_len : c->in.len;
        if (hr.header_len > c->in.len) return;
        http_header_iter_init(&hr, c->in.data, &it);
        while (http_header_next(&it, &nm, &val) && n < H2_MAX_HDR_FIELDS) {
            if (slice_ieq(nm, "link") && val.n)
                fields[n++] = h2_mkfield("link", 4, val.p, val.n, 0);
        }
    }
    if (n > 1) {
        h2_pack_fields(s, st->id, 0, fields, n);
        h2_flush_socket(c->h2_parent ? c->h2_parent : c);
    }
}

static void h2_pump_active_body(Conn *c) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    if (!st || st->end_sent) return;
    while (st->active_body_off < st->active_body.len) {
        size_t avail = st->active_body.len - st->active_body_off;
        int64_t cw = (int64_t)s->fr->connection_window;
        int64_t sw = st->send_window;
        size_t n = avail;
        if (cw <= 0 || sw <= 0) break;
        if (n > s->fr->peer_max_frame_size) n = s->fr->peer_max_frame_size;
        if ((int64_t)n > cw) n = (size_t)cw;
        if ((int64_t)n > sw) n = (size_t)sw;
        if (http2_pack_frame(&s->out, H2_FRAME_DATA, 0, st->id,
                             st->active_body.data + st->active_body_off, n))
            break;
        st->active_body_off += n;
        s->fr->connection_window -= (uint32_t)n;
        st->send_window -= (int64_t)n;
        st->body_sent += n;
    }
    c->ctl_bytes = (uint64_t)st->body_sent;
    if (st->active_body_done &&
        st->active_body_off >= st->active_body.len && !st->end_sent) {
        int emitted = h2_emit_trailers(c, st, 1);
        if (emitted <= 0) {
            /* Flow-controlled DATA carrying END_STREAM (empty is legal). */
            http2_pack_frame(&s->out, H2_FRAME_DATA, H2_FLAG_END_STREAM,
                             st->id, NULL, 0);
        }
        st->end_sent = 1;
        c->ctl_bytes = (uint64_t)st->body_sent;
    }
}

/* ---- RFC 8441 Extended CONNECT WebSocket tunnels over HTTP/2 ---- */

static ssize_t h2_ws_sink_write(void *ctx, const void *data, size_t len) {
    H2Stream *st = (H2Stream *)ctx;
    if (!st || !st->used || !st->is_ws) return -1;
    if (st->out_body.len - st->out_body_off >= H2_MAX_BODY_QUEUE) return 0;
    if (buffer_append(&st->out_body, data, len)) return -1;
    return (ssize_t)len;
}

static ssize_t h2_ws_sink_read_stub(void *ctx, void *buf, size_t cap) {
    (void)ctx; (void)buf; (void)cap;
    return -2;
}

static void h2_ws_ensure_head_sent(Conn *c, H2Stream *st) {
    HpackField fields[1];
    if (st->ws_head_sent || !st->ws || !ws_ready(st->ws)) return;
    fields[0] = h2_mkcstr(":status", "200", 0);
    if (!h2_pack_fields(c->h2s, st->id, 0, fields, 1))
        st->ws_head_sent = 1;
}

static void h2_pump_ws_out(Conn *c, H2Stream *st) {
    H2Session *s = c->h2s;
    size_t pumped = 0;
    if (!st->ws_head_sent || st->end_sent) return;
    while (st->out_body_off < st->out_body.len && pumped < 65536) {
        size_t avail = st->out_body.len - st->out_body_off;
        int64_t cw = (int64_t)s->fr->connection_window;
        int64_t sw = st->send_window;
        size_t n = avail;
        if (cw <= 0 || sw <= 0) break;
        if (n > s->fr->peer_max_frame_size) n = s->fr->peer_max_frame_size;
        if ((int64_t)n > cw) n = (size_t)cw;
        if ((int64_t)n > sw) n = (size_t)sw;
        if (http2_pack_frame(&s->out, H2_FRAME_DATA, 0, st->id,
                             st->out_body.data + st->out_body_off, n))
            break;
        st->out_body_off += n;
        pumped += n;
        s->fr->connection_window -= (uint32_t)n;
        st->send_window -= (int64_t)n;
    }
}

static void h2_ws_backend_update(Conn *c, H2Stream *st) {
    struct epoll_event ev;
    uint32_t events = EPOLLERR | EPOLLHUP;
    int want;
    (void)c;
    if (!st->ws || !st->used) return;
    want = ws_want_backend(st->ws);
    if (want & WS_EV_READ) events |= EPOLLIN;
    if (want & WS_EV_WRITE) events |= EPOLLOUT;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = (void *)((uintptr_t)st | 4u); /* tag low bits = 4 */
    if (epoll_ctl(ep_fd, st->ws_ep_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                  ws_fd(st->ws), &ev) == 0)
        st->ws_ep_done = 1;
}

/* Returns 1 if stream slot was released (caller must not use st again). */
static int h2_pump_ws_stream(Conn *c, H2Stream *st) {
    H2Session *s = c->h2s;
    if (!st->ws) {
        h2_release_stream(c, st);
        return 1;
    }
    if (ws_client_writable(st->ws)) st->ws_done = 1;
    h2_ws_ensure_head_sent(c, st);
    h2_pump_ws_out(c, st);

    if (st->recv_withheld > 0 && ws_wants_client_read(st->ws)) {
        uint32_t cr = st->recv_withheld > (int64_t)H2_MAX_WINDOW_SIZE
                          ? (uint32_t)H2_MAX_WINDOW_SIZE
                          : (uint32_t)st->recv_withheld;
        http2_pack_window_update(&s->out, st->id, cr);
        st->recv_window += (int64_t)cr;
        st->recv_withheld -= (int64_t)cr;
    }

    if (st->ws_done && st->out_body_off >= st->out_body.len) {
        if (st->ws_head_sent) {
            if (!st->end_sent) {
                http2_pack_frame(&s->out, H2_FRAME_DATA, H2_FLAG_END_STREAM,
                                 st->id, NULL, 0);
                st->end_sent = 1;
            }
        } else {
            h2_status_head_end_stream(c, st, 502);
        }
        h2_release_stream(c, st); /* destroys ws and frees out_body */
        return 1;
    }
    if (st->ws && ws_want_backend(st->ws)) h2_ws_backend_update(c, st);
    return 0;
}

static const Site *h2_stream_site(Conn *pc, H2Stream *st) {
    const char *auth = NULL;
    size_t auth_len = 0, n, i;
    char host[MF_NAME_LEN];
    for (i = 0; i < st->hdr_count; i++) {
        if (st->hdrs[i].name_len == 10 &&
            !memcmp(st->hdrs[i].name, ":authority", 10)) {
            auth = st->hdrs[i].value;
            auth_len = st->hdrs[i].value_len;
            break;
        }
        if (st->hdrs[i].name_len == 4 &&
            !memcmp(st->hdrs[i].name, "host", 4)) {
            auth = st->hdrs[i].value;
            auth_len = st->hdrs[i].value_len;
        }
    }
    if (!auth || !auth_len) return pc->site;
    n = auth_len;
    if (auth[0] == '[') {
        const char *e = memchr(auth, ']', n);
        if (e) { auth++; n = (size_t)(e - auth); }
    } else {
        const char *colon = memchr(auth, ':', n);
        if (colon) n = (size_t)(colon - auth);
    }
    if (n >= sizeof(host)) n = sizeof(host) - 1;
    for (i = 0; i < n; i++) {
        char ch = auth[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        host[i] = ch;
    }
    host[n] = 0;
    return pick_site(&listeners[pc->listener], (Slice){host, n}, pc->site);
}

static void h2_start_ws_tunnel(Conn *c, H2Stream *st) {
    const char *tp = NULL;
    size_t tn = 0, i;
    char path[MF_PATH_LEN];
    Slice query = {NULL, 0};
    Route *route;
    const Site *stream_site;
    int stt = 0;
    WsTunnel *ws;

    for (i = 0; i < st->hdr_count; i++) {
        if (!strcmp(st->hdrs[i].name, ":path")) {
            tp = st->hdrs[i].value;
            tn = st->hdrs[i].value_len;
            break;
        }
    }
    if (!tp || http_decode_path((Slice){tp, tn}, path, sizeof(path), &query))
        { h2_reject_preactive(c, st, 400, 0); return; }
    stream_site = h2_stream_site(c, st);
    route = config_route(stream_site, path);
    if (!route || route->type != ROUTE_WS)
        { h2_reject_preactive(c, st, 404, 0); return; }
    st->conn = c;
    st->ws_io.ctx = st;
    st->ws_io.write = h2_ws_sink_write;
    st->ws_io.read = h2_ws_sink_read_stub;
    ws = ws_create_h2(route, (Slice){tp, tn}, c->client, &st->ws_io, &stt);
    if (!ws) { h2_reject_preactive(c, st, stt ? stt : 502, 0); return; }
    st->ws = ws;
    st->state = H2ST_TUNNEL;
    h2_ws_backend_update(c, st);
}

static void h2_ws_backend_event(Conn *c, H2Stream *st, uint32_t evts) {
    int wev = 0;
    H2Session *s = c->h2s;
    if (!s || c->closing || !st->used || !st->ws) return;
    if (evts & (EPOLLIN | EPOLLHUP)) wev |= WS_EV_READ;
    if (evts & EPOLLOUT) wev |= WS_EV_WRITE;
    if (evts & EPOLLERR) wev |= WS_EV_ERROR;
    if (ws_event(st->ws, wev)) st->ws_done = 1;
    h2_pump_ws_stream(c, st);
    if (!c->closing && c->h2s) {
        h2_flush_socket_impl(c);
        h2_conn_update(c);
    }
}

static ssize_t h2_stream_sink_write(Conn *c, const char *data, size_t len) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    size_t queued;
    if (!s || !st || c->closing) return -1;
    queued = st->active_body.len - st->active_body_off;
    if (queued >= H2_MAX_BODY_QUEUE) return 0; /* backpressure to proxy */
    if (!st->sse_hdr_sent) {
        if (buffer_append(&st->sse_buf, data, len)) return -1;
        {
            ptrdiff_t hl = mf_header_end_c(st->sse_buf.data, st->sse_buf.len);
            if (hl < 0) return (ssize_t)len; /* accumulate response head */
            if (h2_emit_http1_headers(c, st->sse_buf.data, (size_t)hl, 0)) return -1;
            st->sse_hdr_sent = 1;
            if ((size_t)hl < st->sse_buf.len) {
                size_t rem = st->sse_buf.len - (size_t)hl;
                if (buffer_append(&st->active_body,
                                  st->sse_buf.data + hl, rem)) return -1;
            }
            st->sse_buf.len = 0;
        }
    } else {
        if (buffer_append(&st->active_body, data, len)) return -1;
    }
    h2_pump_active_body(c);
    return (ssize_t)len;
}

static ssize_t h2_client_write_cb(Conn *c, const char *data, size_t len) {
    return h2_stream_sink_write(c, data, len);
}

/* ---- CONTINUATION / header block completion ---- */

/* Parse an RFC 9218 Priority Field Value (Structured Fields Dictionary):
 * members u (integer 0..7) and i (boolean). Unknown members/parameters are
 * ignored; malformed values are rejected so callers keep prior/default
 * priority. Returns 0 valid (defaults apply for absent members), -1 invalid. */
static int h2_parse_priority_value(const char *v, size_t n, int *urgency,
                                   int *incremental) {
    size_t pos = 0;
    int u = 3, inc = 0;
    while (pos < n) {
        size_t start, end, key_end, val_start, val_end;
        while (pos < n && (v[pos] == ' ' || v[pos] == '\t' || v[pos] == ','))
            pos++;
        if (pos >= n) break;
        start = pos;
        while (pos < n && v[pos] != ',' && v[pos] != ';') pos++;
        end = pos;
        while (end > start && (v[end - 1] == ' ' || v[end - 1] == '\t'))
            end--;
        key_end = start;
        while (key_end < end && v[key_end] != '=') key_end++;
        if (key_end < end) {
            val_start = key_end + 1;
            while (val_start < end &&
                   (v[val_start] == ' ' || v[val_start] == '\t'))
                val_start++;
            val_end = end;
            while (val_end > val_start &&
                   (v[val_end - 1] == ' ' || v[val_end - 1] == '\t'))
                val_end--;
        } else {
            val_start = val_end = end;
        }
        if (key_end == start) return -1;
        if (key_end - start == 1 && v[start] == 'u') {
            if (key_end == end || val_end - val_start != 1 ||
                v[val_start] < '0' || v[val_start] > '7')
                return -1;
            u = v[val_start] - '0';
        } else if (key_end - start == 1 && v[start] == 'i') {
            if (key_end == end) inc = 1;
            else if (val_end - val_start == 2 && v[val_start] == '?' &&
                     v[val_start + 1] == '1') inc = 1;
            else if (val_end - val_start == 2 && v[val_start] == '?' &&
                     v[val_start + 1] == '0') inc = 0;
            else return -1;
        }
        /* Skip any member parameters after ';'. */
        while (pos < n && v[pos] == ';') {
            pos++;
            while (pos < n && v[pos] != ',' && v[pos] != ';') pos++;
        }
        if (pos < n && v[pos] == ',') pos++;
    }
    *urgency = u;
    *incremental = inc;
    return 0;
}

static void h2_pending_prio_set(H2Session *s, uint32_t id, int urgency,
                                int incremental) {
    size_t i, free_i = 16;
    for (i = 0; i < 16; i++) {
        if (s->pending_prio[i].used && s->pending_prio[i].id == id) {
            s->pending_prio[i].urgency = urgency;
            s->pending_prio[i].incremental = incremental;
            return;
        }
        if (free_i == 16 && !s->pending_prio[i].used) free_i = i;
    }
    if (free_i < 16) {
        s->pending_prio[free_i].used = 1;
        s->pending_prio[free_i].id = id;
        s->pending_prio[free_i].urgency = urgency;
        s->pending_prio[free_i].incremental = incremental;
    }
}

static int h2_pending_prio_take(H2Session *s, uint32_t id, int *urgency,
                                int *incremental) {
    size_t i;
    for (i = 0; i < 16; i++) {
        if (s->pending_prio[i].used && s->pending_prio[i].id == id) {
            *urgency = s->pending_prio[i].urgency;
            *incremental = s->pending_prio[i].incremental;
            s->pending_prio[i].used = 0;
            return 1;
        }
    }
    return 0;
}

static void h2_finish_stream_headers(Conn *c, H2Stream *st) {
    H2Session *s = c->h2s;
    size_t mhl = c->site->http2_max_header_list
                     ? c->site->http2_max_header_list : 65536;

    {
        HHeader *hdr = calloc(H2_MAX_HDR_FIELDS, sizeof(*hdr));
        size_t count = 0, i;
        int has_path = 0, has_proto = 0, is_ws = 0;
        if (!hdr) {
            h2_reject_preactive(c, st, 0, H2_ERR_INTERNAL_ERROR);
            return;
        }
        if (hpack_decode(&s->fr->hpack, (const uint8_t *)st->hdr_block.data,
                         st->hdr_block.len, hdr, H2_MAX_HDR_FIELDS, &count,
                         mhl)) {
            hpack_headers_free(hdr, count);
            free(hdr);
            buffer_free(&st->hdr_block);
            h2_release_stream(c, st);
            /* HPACK decoding context desynchronized -> connection error. */
            h2_send_goaway_close(c, H2_ERR_COMPRESSION_ERROR);
            return;
        }
        for (i = 0; i < count; i++) {
            if (!strcmp(hdr[i].name, ":protocol")) {
                has_proto = 1;
                if (hdr[i].value_len == 9 &&
                    !memcmp(hdr[i].value, "websocket", 9)) is_ws = 1;
            }
        }
        if (has_proto && !is_ws) {
            hpack_headers_free(hdr, count); free(hdr);
            h2_reject_preactive(c, st, 400, 0); /* unsupported :protocol */
            return;
        }
        if (hpack_validate_request(hdr, count, has_proto)) {
            hpack_headers_free(hdr, count);
            free(hdr);
            h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
            return;
        }
        /* Enforce content-length and :path rules. */
        for (i = 0; i < count; i++) {
            if (hdr[i].name_len == 14 &&
                !memcmp(hdr[i].name, "content-length", 14)) {
                uint64_t v = 0;
                size_t k;
                if (st->has_content_length || !hdr[i].value_len) {
                    hpack_headers_free(hdr, count); free(hdr);
                    h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
                    return;
                }
                for (k = 0; k < hdr[i].value_len; k++) {
                    unsigned char ch = (unsigned char)hdr[i].value[k];
                    if (ch < '0' || ch > '9' ||
                        v > (UINT64_MAX - (ch - '0')) / 10) {
                        hpack_headers_free(hdr, count); free(hdr);
                        h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
                        return;
                    }
                    v = v * 10 + (ch - '0');
                }
                st->has_content_length = 1;
                st->content_length = v;
            }
            if (hdr[i].name_len == 5 &&
                !memcmp(hdr[i].name, ":path", 5)) {
                const char *p = hdr[i].value;
                has_path = 1;
                size_t n = hdr[i].value_len;
                if (!n || (p[0] != '/' && !(n == 1 && p[0] == '*')) ||
                    memchr(p, '#', n) != NULL) {
                    hpack_headers_free(hdr, count); free(hdr);
                    h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
                    return;
                }
            }
        }
        if (!has_path) {
            hpack_headers_free(hdr, count);
            free(hdr);
            h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
            return;
        }
        if (is_ws) {
            const char *ver = NULL;
            size_t ver_len = 0;
            for (i = 0; i < count; i++)
                if (!strcmp(hdr[i].name, "sec-websocket-version")) {
                    ver = hdr[i].value; ver_len = hdr[i].value_len;
                }
            if (st->end_stream) {
                hpack_headers_free(hdr, count); free(hdr);
                h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
                return;
            }
            if (ver && !(ver_len == 2 && ver[0] == '1' && ver[1] == '3')) {
                hpack_headers_free(hdr, count); free(hdr);
                h2_reject_preactive(c, st, 426, 0); /* version mismatch */
                return;
            }
        }
        if (st->has_content_length && st->content_length > c->site->max_body) {
            hpack_headers_free(hdr, count);
            free(hdr);
            h2_reject_preactive(c, st, 413, 0);
            return;
        }
        st->urgency = 3;
        st->incremental = 0;
        for (i = 0; i < count; i++) {
            if (hdr[i].name_len == 8 && !memcmp(hdr[i].name, "priority", 8) &&
                hdr[i].value) {
                int pu = 3, pi = 0;
                if (h2_parse_priority_value(hdr[i].value, hdr[i].value_len,
                                            &pu, &pi) == 0) {
                    st->urgency = pu;
                    st->incremental = pi;
                }
            }
        }
        st->is_ws = is_ws;
        hpack_headers_free(st->hdrs, st->hdr_count);
        free(st->hdrs);
        st->hdrs = hdr;
        st->hdr_count = count;
        st->headers_done = 1;
        st->hdr_block.len = 0;
        st->hdr_fragments = 0;

        if (st->refused) {
            h2_reject_preactive(c, st, 0, H2_ERR_REFUSED_STREAM);
            return;
        }
        if (st->is_ws) {
            st->state = H2ST_READY;
            return;
        }
        if (st->end_stream) {
            if (st->has_content_length && st->content_length != st->body.len) {
                h2_reject_preactive(c, st, 400, 0);
                return;
            }
            st->state = H2ST_READY;
        } else {
            st->state = H2ST_BODY;
        }
    }
}

/* Decode trailer header block (called before clearing hdr_block). */
static int h2_decode_trailers(Conn *c, H2Stream *st) {
    H2Session *s = c->h2s;
    HHeader th[H2_MAX_HDR_FIELDS];
    size_t tc = 0, i;
    int bad = 0;
    size_t mhl = c->site->http2_max_header_list
                     ? c->site->http2_max_header_list : 65536;
    if (hpack_decode(&s->fr->hpack, (const uint8_t *)st->hdr_block.data,
                     st->hdr_block.len, th, H2_MAX_HDR_FIELDS, &tc, mhl)) {
        hpack_headers_free(th, tc);
        buffer_free(&st->hdr_block);
        h2_release_stream(c, st);
        h2_send_goaway_close(c, H2_ERR_COMPRESSION_ERROR);
        return -1;
    }
    for (i = 0; i < tc; i++) {
        if (th[i].name_len && th[i].name[0] == ':') bad = 1;
        if (th[i].value_len && (memchr(th[i].value, '\r', th[i].value_len) ||
                                memchr(th[i].value, '\n', th[i].value_len) ||
                                memchr(th[i].value, 0, th[i].value_len)))
            bad = 1;
    }
    if (!st->is_ws && !bad) {
        for (i = 0; i < tc; i++) {
            if (buffer_append(&st->trailers_raw, th[i].name, th[i].name_len) ||
                buffer_puts(&st->trailers_raw, ": ") ||
                buffer_append(&st->trailers_raw, th[i].value, th[i].value_len) ||
                buffer_puts(&st->trailers_raw, "\r\n")) {
                bad = 1;
                break;
            }
        }
    }
    hpack_headers_free(th, tc);
    st->hdr_block.len = 0;
    st->hdr_fragments = 0;
    if (st->is_ws) {
        if (bad || !st->end_stream) {
            h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
            return -1;
        }
        st->ws_done = 1;
        return 0;
    }
    if (bad) {
        h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
        return -1;
    }
    if (!st->end_stream) {
        h2_reject_preactive(c, st, 0, H2_ERR_PROTOCOL_ERROR);
        return -1;
    }
    if (st->has_content_length && st->content_length != st->body.len) {
        h2_reject_preactive(c, st, 400, 0);
        return -1;
    }
    st->state = H2ST_READY;
    return 0;
}

/* ---- frame intake ---- */

static void h2_consume_input(Conn *c) {
    H2Session *s = c->h2s;
    size_t off;
    if (!s->preface_done) {
        size_t pavail = s->in.len - s->in_off;
        const uint8_t *pp = (const uint8_t *)s->in.data + s->in_off;
        int pr = http2_preface_partial(pp, pavail);
        if (pr < 0) { h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR); return; }
        if (pr == 0) return; /* need remaining preface bytes */
        s->in_off += H2_PREFACE_LEN;
        s->preface_done = 1;
        s->fr->preface_received = 1;
    }
    off = s->in_off;
    while (off < s->in.len && !s->close_after_flush && !c->closing) {
        const uint8_t *raw = (const uint8_t *)s->in.data + off;
        size_t avail = s->in.len - off;
        uint32_t raw_sid = 0, raw_len = 0;
        H2Frame f;
        size_t consumed = 0;
        int rc;

        if (avail >= H2_FRAME_HEADER_LEN) {
            raw_sid = ((uint32_t)(raw[5] & 0x7fu) << 24) | ((uint32_t)raw[6] << 16) |
                      ((uint32_t)raw[7] << 8) | raw[8];
            raw_len = ((uint32_t)raw[0] << 16) | ((uint32_t)raw[1] << 8) | raw[2];
        }
        /* RFC 9113 §6.10: CONTINUATION must immediately follow HEADERS of
         * the same stream with no intervening frames. Check before parser
         * side effects. */
        if (s->cont_stream_id != 0) {
            if (avail < H2_FRAME_HEADER_LEN) break;
            if (raw[3] != H2_FRAME_CONTINUATION || raw_sid != s->cont_stream_id) {
                h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                return;
            }
        } else if (!s->fr->settings_received) {
            /* Client connection preface must begin with SETTINGS (§3.4). */
            if (avail < H2_FRAME_HEADER_LEN) break;
            if (raw[3] != H2_FRAME_SETTINGS) {
                h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                return;
            }
        }

        rc = http2_frame_parse(s->fr, raw, avail, &consumed, &f);
        if (rc != 1) mf_log(MF_LOG_DEBUG, "h2 parse rc=%d type=%u err=%u",
                            rc, raw[3], s->fr->last_error);
        if (rc == 0) break; /* incomplete frame */
        if (rc < 0) {
            if (s->fr->err_is_stream && s->fr->err_stream_id) {
                /* Advance past offending frame and reset only that stream. */
                size_t step = H2_FRAME_HEADER_LEN + (size_t)raw_len;
                H2Stream *st = h2_find_stream(s, s->fr->err_stream_id);
                off += step <= avail ? step : avail;
                if (st) {
                    Conn *rc = st->rc;
                    if (rc) {
                        st->rc = NULL;
                        rc->h2_stream = NULL;
                        h2_reset_conn_request(rc, 0);
                        h2_free_rc(rc);
                    }
                    h2_send_rst_raw(s, s->fr->err_stream_id,
                                    s->fr->last_error);
                    h2_release_stream(c, st);
                } else {
                    h2_send_rst_raw(s, s->fr->err_stream_id,
                                    s->fr->last_error);
                }
                s->fr->err_is_stream = 0;
                continue;
            }
            h2_send_goaway_close(c, s->fr->last_error);
            return;
        }
        off += consumed;

        switch (f.type) {
        case H2_FRAME_SETTINGS: {
            size_t i;
            if (!f.ack) {
                http2_pack_frame(&s->out, H2_FRAME_SETTINGS, H2_FLAG_ACK, 0,
                                 NULL, 0);
                if (s->fr->stream_window_delta != 0) {
                    for (i = 0; i < s->slot_cap; i++)
                        if (s->slots[i].used)
                            s->slots[i].send_window +=
                                s->fr->stream_window_delta;
                    s->fr->stream_window_delta = 0;
                }
                h2_pump_active_body(c);
            }
            break;
        }

        case H2_FRAME_PING:
            if (!f.ack) http2_pack_ping(&s->out, 1, f.payload);
            break;

        case H2_FRAME_WINDOW_UPDATE:
            if (f.stream_id == 0) {
                size_t wi;
                for (wi = 0; wi < s->slot_cap; wi++) {
                    if (s->slots[wi].used && s->slots[wi].rc) {
                        if (s->slots[wi].state == H2ST_ACTIVE &&
                            s->slots[wi].resp_started)
                            h2_drive_active(s->slots[wi].rc);
                        else
                            h2_pump_active_body(s->slots[wi].rc);
                    }
                    if (s->slots[wi].used && s->slots[wi].is_ws &&
                        s->slots[wi].state == H2ST_TUNNEL)
                        h2_pump_ws_out(c, &s->slots[wi]);
                }
            } else {
                H2Stream *st = h2_find_stream(s, f.stream_id);
                if (st) {
                    int64_t nw = st->send_window + (int64_t)f.window_increment;
                    if (nw > H2_MAX_WINDOW_SIZE) {
                        h2_stream_error(c, st, H2_ERR_FLOW_CONTROL_ERROR);
                    } else {
                        st->send_window = nw;
                        if (st->rc) {
                            if (st->state == H2ST_ACTIVE && st->resp_started)
                                h2_drive_active(st->rc);
                            else
                                h2_pump_active_body(st->rc);
                        } else if (st->is_ws) h2_pump_ws_out(c, st);
                    }
                } else if (f.stream_id > s->last_stream_id) {
                    h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                    return;
                }
            }
            break;

        case H2_FRAME_RST_STREAM: {
            H2Stream *st = h2_find_stream(s, f.stream_id);
            if (st) {
                uint64_t now = now_ms();
                if (!s->rst_window_start ||
                    now - s->rst_window_start >= H2_RST_WINDOW_MS) {
                    s->rst_window_start = now;
                    s->rst_count = 0;
                }
                s->rst_count++;
                if (s->rst_count > H2_MAX_RST_PER_WINDOW) {
                    h2_send_goaway_close(c, H2_ERR_ENHANCE_YOUR_CALM);
                    return;
                }
                if (st->rc) {
                    Conn *rc = st->rc;
                    st->rc = NULL;
                    rc->h2_stream = NULL;
                    h2_reset_conn_request(rc, 0);
                    h2_free_rc(rc);
                }
                h2_release_stream(c, st);
            } else if (f.stream_id > s->last_stream_id) {
                h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                return;
            }
            break;
        }

        case H2_FRAME_GOAWAY:
            s->goaway_peer = 1;
            break;

        case H2_FRAME_HEADERS: {
            H2Stream *st;
            if (f.stream_id == 0 || (f.stream_id & 1u) == 0) {
                h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                return;
            }
            st = h2_find_stream(s, f.stream_id);
            if (st) {
                /* Trailers section (after body headers, or tunnel close). */
                if ((st->state != H2ST_BODY && st->state != H2ST_TUNNEL) ||
                    st->end_stream || st->refused || s->cont_stream_id != 0) {
                    uint32_t errc = st->end_stream || st->refused
                                        ? H2_ERR_STREAM_CLOSED
                                        : H2_ERR_PROTOCOL_ERROR;
                    h2_stream_error(c, st, errc);
                    break;
                }
                st->trailers = 1;
                st->end_stream = f.end_stream ? 1 : 0;
            } else {
                if (f.stream_id <= s->last_stream_id) {
                    h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                    return;
                }
                st = h2_alloc_stream(c, f.stream_id);
                if (!st) {
                    /* Table full despite SETTINGS cap: connection abuse. */
                    h2_send_goaway_close(c, H2_ERR_ENHANCE_YOUR_CALM);
                    return;
                }
                st->end_stream = f.end_stream ? 1 : 0;
                if (s->open_count > s->max_concurrent ||
                    s->goaway_peer || s->close_after_flush || stopping)
                    st->refused = 1;
            }
            if (st->hdr_block.len + f.hdr_block_len > H2_MAX_RAW_HDR_BLOCK ||
                st->hdr_fragments + 1 > H2_MAX_HDR_FRAGMENTS) {
                h2_release_stream(c, st);
                h2_send_goaway_close(c, H2_ERR_ENHANCE_YOUR_CALM);
                return;
            }
            if (f.hdr_block_len &&
                buffer_append(&st->hdr_block, f.hdr_block, f.hdr_block_len)) {
                h2_release_stream(c, st);
                h2_send_goaway_close(c, H2_ERR_INTERNAL_ERROR);
                return;
            }
            st->hdr_fragments++;
            if (f.end_headers) {
                s->cont_stream_id = 0;
                s->cont_st = NULL;
                if (st->trailers) {
                    if (h2_decode_trailers(c, st)) {
                        if (s->close_after_flush) return;
                    }
                } else {
                    h2_finish_stream_headers(c, st);
                    if (s->close_after_flush) return;
                }
            } else {
                s->cont_stream_id = st->id;
                s->cont_st = st;
            }
            break;
        }

        case H2_FRAME_CONTINUATION: {
            H2Stream *st = h2_find_stream(s, f.stream_id);
            /* CONTINUATION sequencing enforced pre-parse via cont_stream_id. */
            if (!st || st->id != s->cont_stream_id) {
                /* Stream was reset mid-header block: consume without HPACK
                 * decode? A reset header block still belongs to HPACK context;
                 * we keep slot alive until END_HEADERS (refused) instead of
                 * releasing early, so this branch is rare. Close connection
                 * rather than corrupt HPACK state. */
                h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                return;
            }
            if (st->hdr_block.len + f.hdr_block_len > H2_MAX_RAW_HDR_BLOCK ||
                st->hdr_fragments + 1 > H2_MAX_HDR_FRAGMENTS) {
                s->cont_stream_id = 0;
                s->cont_st = NULL;
                h2_send_goaway_close(c, H2_ERR_ENHANCE_YOUR_CALM);
                return;
            }
            if (f.hdr_block_len &&
                buffer_append(&st->hdr_block, f.hdr_block, f.hdr_block_len)) {
                s->cont_stream_id = 0;
                s->cont_st = NULL;
                h2_send_goaway_close(c, H2_ERR_INTERNAL_ERROR);
                return;
            }
            st->hdr_fragments++;
            if (f.end_headers) {
                s->cont_stream_id = 0;
                s->cont_st = NULL;
                if (st->trailers) {
                    if (h2_decode_trailers(c, st) && s->close_after_flush) return;
                } else {
                    h2_finish_stream_headers(c, st);
                    if (s->close_after_flush) return;
                }
            }
            break;
        }

        case H2_FRAME_DATA: {
            uint32_t flow_n = (uint32_t)f.payload_len; /* RFC 9113 §5.2 */
            H2Stream *st;
            if (flow_n > s->fr->recv_connection_window) {
                h2_send_goaway_close(c, H2_ERR_FLOW_CONTROL_ERROR);
                return;
            }
            s->fr->recv_connection_window -= flow_n;
            st = h2_find_stream(s, f.stream_id);
            if (!st) {
                if (f.stream_id > s->last_stream_id) {
                    if (flow_n > 0) {
                        http2_pack_window_update(&s->out, 0, flow_n);
                        s->fr->recv_connection_window += flow_n;
                    }
                    h2_send_goaway_close(c, H2_ERR_PROTOCOL_ERROR);
                    return;
                }
                /* DATA on a closed stream is STREAM_CLOSED (RFC 9113
                 * §5.1); emit the error frame before any flow-control
                 * re-credit so the client sees the required error. */
                h2_send_rst_raw(s, f.stream_id, H2_ERR_STREAM_CLOSED);
                break;
            }
            if (st->is_ws) {
                if (flow_n > (uint64_t)st->recv_window) {
                    if (flow_n > 0) {
                        http2_pack_window_update(&s->out, 0, flow_n);
                        s->fr->recv_connection_window += flow_n;
                    }
                    h2_stream_error(c, st, H2_ERR_FLOW_CONTROL_ERROR);
                    break;
                }
                st->recv_window -= (int64_t)flow_n;
                if (st->ws && f.data_len) {
                    if (ws_client_feed(st->ws, (const char *)f.data, f.data_len))
                        st->ws_done = 1;
                }
                if (flow_n > 0) {
                    http2_pack_window_update(&s->out, 0, flow_n);
                    s->fr->recv_connection_window += flow_n;
                    if (st->ws && ws_wants_client_read(st->ws)) {
                        http2_pack_window_update(&s->out, st->id, flow_n);
                        st->recv_window += (int64_t)flow_n;
                    } else if (!st->ws_done) {
                        st->recv_withheld += (int64_t)flow_n;
                    }
                }
                if (f.end_stream) st->ws_done = 1;
                break;
            }
            if (!st->headers_done || st->end_stream) {
                uint32_t errc = st->end_stream ? H2_ERR_STREAM_CLOSED
                                               : H2_ERR_PROTOCOL_ERROR;
                h2_stream_error(c, st, errc);
                break;
            }
            if (flow_n > (uint64_t)st->recv_window) {
                if (flow_n > 0) {
                    http2_pack_window_update(&s->out, 0, flow_n);
                    s->fr->recv_connection_window += flow_n;
                }
                h2_stream_error(c, st, H2_ERR_FLOW_CONTROL_ERROR);
                break;
            }
            st->recv_window -= (int64_t)flow_n;
            if (f.data_len) {
                if (f.data_len > c->site->max_body ||
                    st->body.len > c->site->max_body - f.data_len) {
                    if (flow_n > 0) {
                        http2_pack_window_update(&s->out, 0, flow_n);
                        s->fr->recv_connection_window += flow_n;
                    }
                    h2_reject_preactive(c, st, 413, 0);
                    break;
                }
                if (buffer_append(&st->body, f.data, f.data_len)) {
                    if (flow_n > 0) {
                        http2_pack_window_update(&s->out, 0, flow_n);
                        s->fr->recv_connection_window += flow_n;
                    }
                    h2_reject_preactive(c, st, 0, H2_ERR_INTERNAL_ERROR);
                    break;
                }
            }
            /* Application consumed/buffered these octets: restore windows
             * via WINDOW_UPDATE so sender can keep streaming large bodies. */
            if (flow_n > 0) {
                http2_pack_window_update(&s->out, 0, flow_n);
                http2_pack_window_update(&s->out, st->id, flow_n);
                s->fr->recv_connection_window += flow_n;
                st->recv_window += (int64_t)flow_n;
            }
            if (f.end_stream) {
                st->end_stream = 1;
                if (st->has_content_length &&
                    st->content_length != st->body.len) {
                    h2_stream_error(c, st, H2_ERR_PROTOCOL_ERROR);
                    break;
                }
                if (st->headers_done) st->state = H2ST_READY;
            }
            break;
        }

        case H2_FRAME_PRIORITY_UPDATE: {
            int pu = 3, pi = 0;
            if (h2_parse_priority_value((const char *)f.priority_field,
                                        f.priority_field_len, &pu, &pi) == 0) {
                H2Stream *pst = h2_find_stream(s, f.priority_element);
                if (pst && pst->used) {
                    pst->urgency = pu;
                    pst->incremental = pi;
                } else {
                    h2_pending_prio_set(s, f.priority_element, pu, pi);
                }
            }
            break;
        }

        default:
            /* PRIORITY and unknown extension frames ignored (RFC 9113 §4.1,
             * RFC 9218 obsoletes the dependency tree). */
            break;
        }
    }
    s->in_off = off;
    if (s->in_off == s->in.len) {
        s->in_off = 0;
        s->in.len = 0;
    } else if (s->in_off > 65536) {
        size_t rem = s->in.len - s->in_off;
        memmove(s->in.data, s->in.data + s->in_off, rem);
        s->in.len = rem;
        s->in_off = 0;
    }
}

/* ---- active request execution ---- */

static Conn *h2_new_rc(Conn *pc, H2Stream *st) {
    Conn *c = conn_alloc();
    if (!c) return NULL;
    c->fd = pc->fd;
    c->listener = pc->listener;
    memcpy(c->client, pc->client, sizeof(c->client));
    memcpy(c->local_addr, pc->local_addr, sizeof(c->local_addr));
    c->is_h2 = 1;
    c->h2s = pc->h2s;
    c->h2_parent = pc;
    c->h2_stream = st;
    c->be_fd = -1;
    c->ctl_slot = UINT32_MAX;
    c->site = pc->site;
    c->cache = &caches[c->site - cfg.sites];
    c->client_io.ctx = c;
    c->client_io.write = client_write_cb;
    c->client_io.read = client_read_cb;
    st->rc = c;
    st->state = H2ST_ACTIVE;
    return c;
}

static int h2_token_ok(Slice s) {
    size_t i;
    if (!s.p || !s.n) return 0;
    for (i = 0; i < s.n; i++) {
        unsigned char c = (unsigned char)s.p[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9'))
            continue;
        switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            continue;
        default:
            return 0;
        }
    }
    return 1;
}

/* Fill HttpRequest directly from decoded HTTP/2 headers, avoiding the
 * synthetic HTTP/1.1 head reparse and request-body copy. The raw HTTP/1.1
 * header block is still synthesized for gateway/backends that consume it. */
static int h2_fill_request(Conn *c, H2Stream *st, Slice method, Slice target,
                           Slice auth) {
    HttpRequest *r = &c->req;
    size_t i;
    int have_cc = 0, pragma_nc = 0;
    if (!method.p || method.n > 8192 || !h2_token_ok(method)) return 400;
    if (!target.p || !target.n || target.n > 8192 ||
        (target.p[0] != '/' && !(target.n == 1 && target.p[0] == '*')))
        return 400;
    if (c->site && c->in.len > c->site->max_header) return 431;
    for (i = 0; i < target.n; i++) {
        unsigned char ch = (unsigned char)target.p[i];
        if (ch < 0x20 || ch == 0x7f) return 400;
    }
    memset(r, 0, sizeof(*r));
    r->method = method;
    r->target = target;
    r->host = auth.n ? auth : (Slice){"localhost", 9};
    r->minor = 1;
    r->keep_alive = 1;
    r->header_len = c->in.len;
    r->body = st->body.data ? (const char *)st->body.data : "";
    r->body_len = st->body.len;
    r->wire_len = c->in.len + st->body.len;
    r->priority_urgency = st->urgency;
    if (st->trailers_raw.len)
        r->trailers = (Slice){st->trailers_raw.data, st->trailers_raw.len};
    for (i = 0; i < st->hdr_count; i++) {
        const HHeader *hh = &st->hdrs[i];
        Slice nm = {hh->name, hh->name_len};
        Slice v = {hh->value ? hh->value : "", hh->value_len};
        if (nm.n && nm.p[0] == ':') continue;
        if (slice_ieq(nm, "host") || slice_ieq(nm, "content-length") ||
            slice_ieq(nm, "expect")) continue;
        if (slice_ieq(nm, "content-type")) r->content_type = v;
        else if (slice_ieq(nm, "accept-encoding")) {
            if (!r->has_accept_encoding) {
                r->accept_encoding = v;
                r->has_accept_encoding = 1;
            }
        } else if (slice_ieq(nm, "range")) {
            if (!r->range.p) r->range = v;
        } else if (slice_ieq(nm, "if-none-match")) r->if_none_match = v;
        else if (slice_ieq(nm, "if-match")) {
            if (!r->if_match.p) r->if_match = v;
        } else if (slice_ieq(nm, "if-modified-since")) {
            if (!r->if_modified_since.p) r->if_modified_since = v;
        } else if (slice_ieq(nm, "if-unmodified-since")) {
            if (!r->if_unmodified_since.p) r->if_unmodified_since = v;
        } else if (slice_ieq(nm, "if-range")) {
            if (!r->if_range.p) r->if_range = v;
        } else if (slice_ieq(nm, "available-dictionary")) {
            if (!r->available_dictionary.p) r->available_dictionary = v;
        } else if (slice_ieq(nm, "dictionary-id")) {
            if (!r->dictionary_id.p) r->dictionary_id = v;
        } else if (slice_ieq(nm, "cache-control")) {
            have_cc = 1;
            if (http_cache_control_no_cache(v)) r->cache_no_cache = 1;
        } else if (slice_ieq(nm, "pragma")) {
            if (slice_has_token(v, "no-cache")) pragma_nc = 1;
        } else if (slice_ieq(nm, "x-request-id")) {
            if (!r->x_request_id.p) r->x_request_id = v;
        } else if (slice_ieq(nm, "referer")) {
            if (!r->referer.p) r->referer = v;
        } else if (slice_ieq(nm, "user-agent")) {
            if (!r->user_agent.p) r->user_agent = v;
        }
    }
    if (pragma_nc && !have_cc) r->cache_no_cache = 1;
    return 0;
}

static void h2_start_stream(Conn *pc, H2Stream *st) {
    Conn *c;
    Slice method = {0}, target = {0}, auth = {0}, host = {0};
    size_t i;
    char cl_buf[64];

    c = h2_new_rc(pc, st);
    if (!c) {
        h2_reject_preactive(pc, st, 500, 0);
        return;
    }

    for (i = 0; i < st->hdr_count; i++) {
        HHeader *hh = &st->hdrs[i];
        if (hh->name_len == 7 && !memcmp(hh->name, ":method", 7))
            method = (Slice){hh->value, hh->value_len};
        else if (hh->name_len == 5 && !memcmp(hh->name, ":path", 5))
            target = (Slice){hh->value, hh->value_len};
        else if (hh->name_len == 10 && !memcmp(hh->name, ":authority", 10))
            auth = (Slice){hh->value, hh->value_len};
        else if (hh->name_len == 4 && !memcmp(hh->name, "host", 4))
            host = (Slice){hh->value, hh->value_len};
    }
    if (!auth.p || !auth.n) auth = host;

    /* Synthesize only the raw HTTP/1.1 header block into c->in for consumers
     * that still expect raw headers (gateway, proxy, FastCGI), and fill the
     * parsed HttpRequest directly from the H2 header fields. */
    buffer_clear(&c->in);
    if ((method.n && buffer_append(&c->in, method.p, method.n)) ||
        buffer_puts(&c->in, " ") ||
        (target.n && buffer_append(&c->in, target.p, target.n)) ||
        buffer_puts(&c->in, " HTTP/1.1\r\nhost: ") ||
        (auth.n && buffer_append(&c->in, auth.p, auth.n)) ||
        (!auth.n && buffer_puts(&c->in, "localhost")) ||
        buffer_puts(&c->in, "\r\n")) {
        buffer_clear(&c->in);
        h2_reject_preactive(pc, st, 0, H2_ERR_INTERNAL_ERROR);
        return;
    }
    for (i = 0; i < st->hdr_count; i++) {
        HHeader *hh = &st->hdrs[i];
        Slice nm = {hh->name, hh->name_len};
        if (nm.n && nm.p[0] == ':') continue;
        if (slice_ieq(nm, "host") || slice_ieq(nm, "content-length") ||
            slice_ieq(nm, "expect")) continue;
        if (buffer_append(&c->in, nm.p, nm.n) ||
            buffer_puts(&c->in, ": ") ||
            (hh->value_len && buffer_append(&c->in, hh->value, hh->value_len)) ||
            buffer_puts(&c->in, "\r\n")) {
            buffer_clear(&c->in);
            h2_reject_preactive(pc, st, 0, H2_ERR_INTERNAL_ERROR);
            return;
        }
    }
    if (st->body.len || st->has_content_length) {
        int n = snprintf(cl_buf, sizeof(cl_buf), "content-length: %zu\r\n",
                         st->body.len);
        if (n > 0 && buffer_append(&c->in, cl_buf, (size_t)n)) {
            buffer_clear(&c->in);
            h2_reject_preactive(pc, st, 0, H2_ERR_INTERNAL_ERROR);
            return;
        }
    }
    if (buffer_puts(&c->in, "\r\n")) {
        buffer_clear(&c->in);
        h2_reject_preactive(pc, st, 0, H2_ERR_INTERNAL_ERROR);
        return;
    }

    {
        int pr;
        gateway_reset_request(c);
        c->req_id[0] = 0;
        c->ctl_status = 0;
        c->ctl_bytes = 0;
        pr = h2_fill_request(c, st, method, target, auth);
        if (pr == 0) dispatch_request(c);
        else send_error(c, pr);
    }
}

static void h2_drive_active(Conn *c) {
    H2Session *s = c->h2s;
    H2Stream *st = c->h2_stream;
    if (!st || c->closing) return;
    if (c->state == 1)
        dl_set(c, now_ms() + (uint64_t)c->site->backend_timeout * 1000u);
    else if (c->state == 2)
        dl_set(c, now_ms() + (uint64_t)c->site->send_timeout * 1000u);

    if (c->state == 1) {
        if (c->backend && backend_streams(c->backend)) {
            /* Drain proxy's pending client bytes if we previously applied
             * backpressure and now have room. */
            if (backend_client_blocked(c->backend) &&
                st->active_body.len - st->active_body_off < H2_MAX_BODY_QUEUE) {
                int r = backend_event(c->backend, BEV_FLUSH);
                (void)r; /* proxy loops inside BEV_FLUSH through our sink */
            }
            h2_pump_active_body(c);
            if (backend_finished(c->backend) &&
                !backend_client_blocked(c->backend) &&
                st->active_body_off >= st->active_body.len) {
                if (st->sse_hdr_sent) {
                    if (!st->end_sent) {
                        int emitted = h2_emit_trailers(c, st, 1);
                        if (emitted <= 0) {
                            http2_pack_frame(&s->out, H2_FRAME_DATA,
                                             H2_FLAG_END_STREAM, st->id,
                                             NULL, 0);
                        }
                        st->end_sent = 1;
                    }
                    c->ctl_bytes = (uint64_t)st->body_sent;
                    h2_finish_stream_ctx(c, 1);
                } else {
                    int stt = backend_status(c->backend);
                    st->active_body.len = 0;
                    st->active_body_off = 0;
                    send_error(c, stt ? stt : 502);
                    c->state = 2;
                }
            }
        }
        return;
    }

    if (c->state == 2) {
        if (!st->resp_started) {
            ptrdiff_t hl = mf_header_end_c(c->out.data, c->out.len);
            int is_head, no_body;
            if (hl < 0) {
                HpackField ef[1];
                ef[0] = h2_mkcstr(":status", "502", 0);
                h2_pack_fields(s, st->id, 1, ef, 1);
                c->ctl_status = 502;
                c->ctl_bytes = 0;
                st->body_sent = 0;
                st->active_body_done = 1;
                st->end_sent = 1;
                h2_finish_stream_ctx(c, 1);
                return;
            }
            {
                const char *p = c->out.data;
                const char *line_end = memchr(p, '\n', (size_t)hl);
                const char *sp = line_end ? memchr(p, ' ', (size_t)(line_end - p))
                                          : NULL;
                int status = (sp && (size_t)(line_end - sp) >= 4)
                                 ? (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0')
                                 : 200;
                no_body = (status == 204 || status == 304);
            }
            is_head = slice_ieq(c->req.method, "HEAD");
            if (is_head) no_body = 1;
            if (h2_emit_http1_headers(c, c->out.data, (size_t)hl, no_body))
                return;
            {
                size_t rem = c->out.len - (size_t)hl;
                if (rem) memmove(c->out.data, c->out.data + hl, rem);
                c->out.len = rem;
                if (c->out.data) c->out.data[rem] = 0;
            }
            if (no_body) {
                c->ctl_bytes = 0;
                st->body_sent = 0;
                st->end_sent = 1;
                st->active_body_done = 1;
                h2_finish_stream_ctx(c, 1);
                return;
            }
        }
        if (c->mem_body && c->mem_body_len) {
            h2_pump_mem_body(c);
            return;
        }
        if (c->out.len) {
            if (buffer_append(&st->active_body, c->out.data, c->out.len)) return;
            c->out.len = 0;
            if (c->out.data) c->out.data[0] = 0;
        }
        if (c->entry && !c->entry->data &&
            st->active_body_off >= st->active_body.len) {
            h2_pump_file_direct(c);
            return;
        }
        if (c->entry && !c->entry->data) {
            while (c->file_rem > 0 &&
                   st->active_body.len - st->active_body_off < 65536 &&
                   s->out.len < 256u * 1024u) {
                char tmp[16384];
                size_t want = c->file_rem < sizeof(tmp) ? (size_t)c->file_rem : sizeof(tmp);
                ssize_t n = pread(c->entry->file, tmp, want, (off_t)c->file_off);
                if (n > 0) {
                    if (buffer_append(&st->active_body, tmp, (size_t)n)) return;
                    c->file_off += (uint64_t)n;
                    c->file_rem -= (uint64_t)n;
                } else if (n < 0 && errno == EINTR) {
                    continue;
                } else {
                    st->active_eof = 1;
                    break;
                }
            }
            if (c->file_rem == 0) st->active_eof = 1;
        } else {
            st->active_eof = 1;
        }
        st->active_body_done = st->active_eof;
        h2_pump_active_body(c);
        if (st->active_body_done &&
            st->active_body_off >= st->active_body.len) {
            h2_finish_stream_ctx(c, 1);
        }
    }
}

static int h2_flush_socket_impl(Conn *c) {
    H2Session *s = c->h2s;
    while (s->out_off < s->out.len) {
        const char *p = s->out.data + s->out_off;
        size_t n = s->out.len - s->out_off;
        if (c->tls) {
            int w = mf_tls_write(c->tls, p, n);
            if (w > 0) { s->out_off += (size_t)w; continue; }
            if (w == 0) return 0;
            return -1;
        } else {
            ssize_t w = write(c->fd, p, n);
            if (w > 0) { s->out_off += (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
            return -1;
        }
    }
    s->out_off = 0;
    s->out.len = 0;
    if (s->out.data) s->out.data[0] = 0;
    return 0;
}

/* Static forward prototype satisfied above by small wrapper. */
static int h2_flush_socket(Conn *c) {
    return h2_flush_socket_impl(c);
}

#define H2_MAX_ACTIVE_STREAMS 32u

static int h2_count_active(H2Session *s) {
    size_t i;
    int n = 0;
    if (!s) return 0;
    for (i = 0; i < s->slot_cap; i++)
        if (s->slots[i].used && s->slots[i].rc) n++;
    return n;
}

static int h2_any_send_work(H2Session *s) {
    size_t i;
    if (!s) return 0;
    for (i = 0; i < s->slot_cap; i++) {
        H2Stream *st = &s->slots[i];
        if (!st->used) continue;
        if (st->rc && st->rc->state == 2) {
            int pending;
            if (!st->resp_started) return 1;
            pending = st->active_body_off < st->active_body.len ||
                      (st->rc->mem_body &&
                       st->rc->mem_body_off < st->rc->mem_body_len) ||
                      (st->rc->entry && !st->rc->entry->data &&
                       st->rc->file_rem > 0);
            if (pending && s->fr->connection_window > 0 &&
                st->send_window > 0)
                return 1;
            continue;
        }
        if (st->active_body_off < st->active_body.len &&
            s->fr->connection_window > 0 && st->send_window > 0)
            return 1;
    }
    return 0;
}

static void h2_run(Conn *c) {
    H2Session *s;
    size_t budget = 0, max_budget, i;
    if (!c || !c->is_h2 || !(s = c->h2s) || c->closing) return;
    max_budget = s->slot_cap * 4 + 64;

    h2_consume_input(c);
    if (c->closing) return;

    if (s->close_after_flush) {
        for (i = 0; i < s->slot_cap; i++) {
            Conn *rc = s->slots[i].used ? s->slots[i].rc : NULL;
            if (rc) {
                s->slots[i].rc = NULL;
                rc->h2_stream = NULL;
                h2_reset_conn_request(rc, 0);
                h2_free_rc(rc);
            }
        }
    }

    while (!c->closing && !s->close_after_flush && budget++ < max_budget) {
        int started = 0;
        int before = h2_count_active(s);
        int after;
        int ready_left = 0;
        /* Start READY streams while below the concurrency cap. Completed
         * streams are driven inline below and release their slots. */
        for (;;) {
            H2Stream *pick = NULL;
            int active = h2_count_active(s);
            if (active >= (int)H2_MAX_ACTIVE_STREAMS) break;
            if (!s->preface_done || !s->fr->settings_received || s->goaway_peer)
                break;
            for (i = 0; i < s->slot_cap; i++) {
                H2Stream *cand = &s->slots[i];
                if (!cand->used || cand->state != H2ST_READY) continue;
                if (!pick || cand->urgency < pick->urgency ||
                    (cand->urgency == pick->urgency && cand->id < pick->id))
                    pick = cand;
            }
            if (!pick) break;
            if (pick->is_ws) {
                h2_start_ws_tunnel(c, pick);
                if (c->closing) return;
                started++;
                continue;
            }
            h2_start_stream(c, pick);
            if (c->closing) return;
            started++;
            if (pick->rc) h2_drive_active(pick->rc);
            if (c->closing) return;
        }
        /* Drive all active request contexts (including ones whose backend
         * completed since the last pass). */
        for (i = 0; i < s->slot_cap; i++) {
            H2Stream *st = &s->slots[i];
            if (st->used && st->rc) {
                h2_drive_active(st->rc);
                if (c->closing) return;
            }
        }
        after = h2_count_active(s);
        for (i = 0; i < s->slot_cap; i++)
            if (s->slots[i].used && s->slots[i].state == H2ST_READY)
                ready_left = 1;
        if (!ready_left) break;
        if (!started && after == before) break;
    }

    if (!s->close_after_flush && !c->closing) {
        for (i = 0; i < s->slot_cap; i++) {
            if (s->slots[i].used && s->slots[i].is_ws &&
                s->slots[i].state == H2ST_TUNNEL) {
                h2_pump_ws_stream(c, &s->slots[i]);
                if (c->closing) return;
            }
        }
    }

    if (h2_flush_socket_impl(c)) { conn_close(c); return; }
    if (c->closing) return;

    if (s->close_after_flush && s->out.len == 0) {
        conn_close(c);
        return;
    }

    {
        int work_left = 0;
        if (s->out.len) work_left = 1;
        for (i = 0; i < s->slot_cap; i++)
            if (s->slots[i].used && s->slots[i].state == H2ST_READY)
                work_left = 1;
        s->run_again = work_left && s->preface_done &&
                        s->fr->settings_received && !s->goaway_peer &&
                        !s->close_after_flush;
    }
    if (stopping && h2_count_active(s) == 0 && s->out.len == 0) {
        conn_close(c);
        return;
    }
    if (s->out.len)
        dl_set(c, now_ms() + (uint64_t)c->site->send_timeout * 1000u);
    else if (h2_count_active(s) == 0)
        dl_set(c, now_ms() + (uint64_t)c->site->keepalive_timeout * 1000u);
    else
        dl_clear(c);
    h2_conn_update(c);
}

static void h2_sweep_stream(Conn *c) {
    H2Stream *st = c ? c->h2_stream : NULL;
    Conn *pc = c ? c->h2_parent : NULL;
    if (!c || !st || !pc || pc->closing) return;
    if (c->state == 1) {
        backend_ep_detach(c);
        if (c->backend) backend_destroy(c->backend);
        c->backend = NULL;
        c->be_fd = -1;
        c->be_ep_done = 0;
        send_error(c, 504);
        h2_drive_active(c);
        if (!pc->closing) h2_conn_update(pc);
    } else {
        uint32_t id = st->id;
        st->rc = NULL;
        c->h2_stream = NULL;
        h2_reset_conn_request(c, 0);
        h2_free_rc(c);
        h2_release_stream(pc, st);
        h2_send_rst_raw(pc->h2s, id, 2 /* CANCEL */);
        if (!pc->closing) h2_conn_update(pc);
    }
}

static void h2_conn_update(Conn *c) {
    struct epoll_event ev;
    uint32_t events = EPOLLIN | EPOLLERR | EPOLLHUP;
    uint32_t want_out;
    H2Session *s = c->h2s;
    if (c->closing || !s) return;

    want_out = (s->out.len != 0) || h2_any_send_work(s);
    if (c->tls) {
        if (mf_tls_want_write(c->tls)) want_out = 1;
        else if (mf_tls_want_read(c->tls)) want_out = 0;
    }
    if (want_out) events |= EPOLLOUT;
    if (c->ep_ctl_done && c->ep_events == events)
        return; /* interest mask unchanged: no epoll_ctl syscall */
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = c;
    if (epoll_ctl(ep_fd, c->ep_ctl_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                  c->fd, &ev)) {
        conn_close(c);
        return;
    }
    c->ep_ctl_done = 1;
    c->ep_events = events;
}

static void h2_tls_decrypt_to_in(Conn *c, int *fatal) {
    H2Session *s = c->h2s;
    *fatal = 0;
    for (;;) {
        int r = mf_tls_read(c->tls, &s->in);
        if (r > 0) continue;
        if (r == 0) return;
        if (r == MF_TLS_IO_EOF) { c->tls_eof = 1; return; }
        *fatal = 1;
        return;
    }
}

static void h2_on_client_event(Conn *c, uint32_t evts) {
    H2Session *s = c->h2s;
    if (!s || c->closing) return;

    if (evts & EPOLLERR) { conn_close(c); return; }

    if (c->tls) {
        if (evts & (EPOLLIN | EPOLLHUP)) {
            if (tls_read_socket(c)) { conn_close(c); return; }
        }
        {
            int fatal = 0;
            h2_tls_decrypt_to_in(c, &fatal);
            if (fatal) { conn_close(c); return; }
        }
        /* If TLS layer needs ciphertext flushed or we have bytes buffered,
         * h2_run's h2_flush_socket_impl will drive SSL_write. */
        (void)0;
    } else if (evts & (EPOLLIN | EPOLLHUP)) {
        for (;;) {
            char buf[16384];
            ssize_t n = read(c->fd, buf, sizeof(buf));
            if (n > 0) {
                if (s->in.len - s->in_off > 4u * 1024u * 1024u) {
                    h2_send_goaway_close(c, H2_ERR_ENHANCE_YOUR_CALM);
                    break;
                }
                if (buffer_append(&s->in, buf, (size_t)n)) {
                    conn_close(c);
                    return;
                }
                continue;
            }
            if (n == 0) { c->sock_eof = 1; break; }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            conn_close(c);
            return;
        }
    }

    h2_run(c);
    if (c->closing) return;

    if ((c->sock_eof || c->tls_eof) && h2_count_active(s) == 0 &&
        (s->in.len - s->in_off) == 0 && s->out.len == 0) {
        conn_close(c);
    }
}

static void h2_on_backend_event(Conn *c, uint32_t evts) {
    int r;
    if (c->closing || c->state != 1 || !c->backend) return;

    if (evts & EPOLLOUT) {
        r = backend_event(c->backend, BEV_WRITE);
        if (r == 1) { handle_backend_done(c); goto done; }
        if (r == BEV_RECONNECT) {
            c->be_fd = backend_fd(c->backend);
            c->be_ep_done = 0;
            goto done;
        }
        if (r < 0) {
            int stt = backend_status(c->backend);
            send_error(c, stt ? stt : 502);
            goto done;
        }
    }
    if (c->state == 1 && c->backend && (evts & (EPOLLIN | EPOLLERR | EPOLLHUP))) {
        r = backend_event(c->backend, BEV_READ);
        if (r == 1) { handle_backend_done(c); goto done; }
        if (r == BEV_RECONNECT) {
            c->be_fd = backend_fd(c->backend);
            c->be_ep_done = 0;
            goto done;
        }
        if (r < 0) {
            int stt = backend_status(c->backend);
            send_error(c, stt ? stt : 502);
            goto done;
        }
    }

done:
    if (!c->closing && c->state == 1 && c->backend)
        backend_update(c);
    if (!c->closing) {
        Conn *pc = c->h2_parent ? c->h2_parent : c;
        h2_run(pc);
    }
}

static void h2_feed_from_c_in(Conn *c) {
    H2Session *s = c->h2s;
    if (!c->is_h2 || !s) return;
    if (c->in.len) {
        if (buffer_append(&s->in, c->in.data, c->in.len)) {
            conn_close(c);
            return;
        }
        c->in.len = 0;
        if (c->in.data) c->in.data[0] = 0;
    }
    h2_run(c);
}

static int h2_b64url_decode(const char *s, size_t n, uint8_t *out, size_t cap,
                            size_t *out_len) {
    size_t i, o = 0;
    unsigned acc = 0, bits = 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        unsigned v;
        if (c == '=') break;
        if (c >= 'A' && c <= 'Z') v = (unsigned)(c - 'A');
        else if (c >= 'a' && c <= 'z') v = (unsigned)(c - 'a') + 26;
        else if (c >= '0' && c <= '9') v = (unsigned)(c - '0') + 52;
        else if (c == '-') v = 62;
        else if (c == '_') v = 63;
        else return -1;
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (o >= cap) return -1;
            out[o++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    if (bits >= 6 || (bits > 0 && (acc & ((1u << bits) - 1u)) != 0)) return -1;
    *out_len = o;
    return 0;
}

static int h2_upgrade_start(Conn *c, const char *raw101, size_t raw101_len,
                            const char *h2set, size_t h2set_len) {
    uint8_t sbytes[512], frame[9 + 512];
    size_t sn = 0, consumed = 0;
    H2Session *s;
    H2Stream *st1;
    H2Frame hf;
    unsigned saved_ack;

    if (h2_b64url_decode(h2set, h2set_len, sbytes, sizeof(sbytes), &sn))
        return -1;
    if (sn % 6 != 0) return -1;

    s = h2_session_alloc(c, raw101, raw101_len);
    if (!s) return -1;

    /* Apply HTTP2-Settings as a SETTINGS frame without sending an ACK for it
     * (RFC 7540 §3.2.1). */
    if (sn) {
        frame[0] = (uint8_t)((sn >> 16) & 0xffu);
        frame[1] = (uint8_t)((sn >> 8) & 0xffu);
        frame[2] = (uint8_t)(sn & 0xffu);
        frame[3] = H2_FRAME_SETTINGS;
        frame[4] = 0;
        frame[5] = frame[6] = frame[7] = frame[8] = 0;
        memcpy(frame + 9, sbytes, sn);
        saved_ack = s->fr->settings_ack_pending;
        if (http2_frame_parse(s->fr, frame, 9 + sn, &consumed, &hf) != 1) {
            h2_session_destroy(s);
            return -1;
        }
        s->fr->settings_ack_pending = saved_ack;
        s->fr->settings_received = 0; /* client's own SETTINGS after preface */
    }

    c->h2s = s;
    c->is_h2 = 1;
    st1 = h2_alloc_stream(c, 1);
    if (!st1) {
        c->h2s = NULL;
        c->is_h2 = 0;
        h2_session_destroy(s);
        return -1;
    }
    st1->end_stream = 1;
    st1->headers_done = 1;
    {
        Conn *rc = h2_new_rc(c, st1);
        int pr;
        if (!rc) {
            h2_reject_preactive(c, st1, 0, H2_ERR_INTERNAL_ERROR);
            return 0;
        }
        if (c->in.len && buffer_append(&rc->in, c->in.data, c->in.len)) {
            h2_reject_preactive(c, st1, 0, H2_ERR_INTERNAL_ERROR);
            return 0;
        }
        buffer_clear(&c->in);
        c->req_id[0] = 0;
        c->ctl_status = 0;
        c->ctl_bytes = 0;
        gateway_reset_request(rc);
        pr = http_parse(&rc->req, rc->in.data, rc->in.len,
                        rc->site->max_header, rc->site->max_body);
        rc->req_id[0] = 0;
        if (pr == 0) {
            rc->req.keep_alive = 1;
            dispatch_request(rc);
        } else {
            send_error(rc, pr == 1 ? 400 : pr);
        }
    }
    if (!c->closing) h2_run(c);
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
                if (c->closing) return;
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
            arm_request_deadline(c);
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

/* h2c prior-knowledge detection (RFC 9113 §3.3): recognize matching partial
 * prefaces before HTTP/1.1 parsing. Returns 1 when the buffer was consumed
 * (preface wait/start or invalid-preface close) and 0 to continue HTTP/1.x. */
static int h2_prior_check(Conn *c) {
    int pr;
    if (c->is_h2 || !c->site->http2 || !c->site->http2_prior_knowledge)
        return 0;
    pr = http2_preface_partial((const uint8_t *)c->in.data, c->in.len);
    if (pr == 0) { conn_update(c); return 1; }
    if (pr == 1) {
        h2_session_start(c);
        h2_feed_from_c_in(c);
        return 1;
    }
    /* Non-preface bytes: serve HTTP/1.x when the first line is a valid
     * HTTP/1 request line, otherwise terminate the connection (RFC 9113
     * §3.5 invalid connection preface must not get an HTTP/1 response). */
    if (pr < 0) {
        const char *nl = memchr(c->in.data, '\n',
                                c->in.len ? c->in.len : 1);
        if (nl && c->in.len >= 4) {
            size_t linelen = (size_t)(nl - (const char *)c->in.data);
            if (!memmem(c->in.data, linelen, " HTTP/1.", 8) &&
                !(linelen >= 8 && memmem(c->in.data, linelen,
                                         "HTTP/1.", 7))) {
                conn_close(c);
                return 1;
            }
        }
    }
    return 0;
}

/* First byte of a request on an idle keep-alive connection tightens the
 * deadline from keepalive_timeout to header_timeout (once per request). */
static void arm_request_deadline(Conn *c) {
    if (!c || c->closing || !c->awaiting_request) return;
    c->awaiting_request = 0;
    c->body_deadline_armed = 0;
    dl_set(c, now_ms() +
               (uint64_t)(c->site ? c->site->header_timeout : 15u) * 1000u);
}

static void handle_request_bytes(Conn *c) {
    if (c->is_h2) {
        h2_on_client_event(c, EPOLLIN);
        return;
    }
    if (c->tls) {
        handle_tls_progress(c, 1);
        return;
    }
    /* Parse already-buffered bytes first (pipelined keep-alive requests and
     * the common case where accept() already read a complete request) so we
     * avoid an extra read() + EAGAIN per request. Only fetch more data while
     * the parser reports a partial request. */
    if (c->in.len > 0) {
        if (h2_prior_check(c)) return;
        arm_request_deadline(c);
        if (parse_and_dispatch(c) == 0) return;
    }
    for (;;) {
        ssize_t n;
        if (MF_UNLIKELY(buffer_reserve(&c->in, 16384))) {
            conn_close(c);
            return;
        }
        n = read(c->fd, c->in.data + c->in.len,
                 c->in.cap - c->in.len - 1);
        if (MF_LIKELY(n > 0)) {
            c->in.len += (size_t)n;
            c->in.data[c->in.len] = 0;
            if (h2_prior_check(c)) return;
            arm_request_deadline(c);
            if (parse_and_dispatch(c) == 0) return;
            continue;
        }
        if (MF_UNLIKELY(n == 0)) {
            conn_close(c); /* client vanished */
            return;
        }
        if (errno == EINTR) continue;
        if (MF_LIKELY(errno == EAGAIN || errno == EWOULDBLOCK)) return;
        conn_close(c);
        return;
    }
}

/* ---------- write pump ---------- */

static void finish_request(Conn *c) {
    CacheEntry *entry = c->entry;
    if (c->is_h2) return;
    Backend *backend = c->backend;
    size_t consumed = c->req.wire_len ? c->req.wire_len
                                        : (c->req.header_len + c->req.body_len);
    int keep = c->req.keep_alive && !stopping &&
               !(c->tls && (c->tls_eof || c->sock_eof));

    /* Request/response log: emit at the site's configured verbosity/format.
     * Always logged at INFO level (controlled by site log_level gate inside
     * mf_log_request). This must run before the stats block below clears
     * ctl_status/ctl_bytes. */
    if (c->req_id[0]) {
        unsigned sl = c->site ? c->site->log_level : (unsigned)MF_LOG_INFO;
        int want = sl >= MF_LOG_INFO;
        if (!want && mf_ctl &&
            (__atomic_load_n(&mf_ctl->log_override, __ATOMIC_ACQUIRE) &
             MF_LOG_OVERRIDE_LEVEL) &&
            mf_log_get_level() >= MF_LOG_INFO)
            want = 1;
        if (want) {
            const char *proto = c->req.minor ? "HTTP/1.1" : "HTTP/1.0";
            uint64_t lat_us = c->req_start_us
                                  ? now_us() - c->req_start_us : 0;
            mf_log_request(c->req_id, c->client,
                           c->req.method, c->req.target, proto,
                           c->ctl_status, c->ctl_bytes,
                           c->req.referer, c->req.user_agent,
                           sl, c->site ? c->site->log_format
                                       : (unsigned)MF_LOG_FORMAT_COMMON,
                           lat_us);
        }
        c->req_id[0] = 0; /* request is complete; a new one gets a new ID */
        c->req_start_us = 0;
    }
    c->sent_100_continue = 0;
    c->body_deadline_armed = 0;

    /* Stats: count the response bytes the client is about to receive.
     * The write pump has already drained c->out by the time this runs,
     * so the byte count comes from c->ctl_bytes (set when the response
     * was queued). */
    if (c->ctl_status) {
        mf_stat_request(c->site - cfg.sites, c->ctl_status, c->ctl_bytes);
        c->ctl_status = 0;
        c->ctl_bytes = 0;
    }

    c->early.len = 0;
    c->entry = NULL;
    c->backend = NULL;
    c->state = 0;
    /* http_parse() zero-initializes c->req for the next request; avoid a
     * second per-request memset here. */
    c->file_off = 0;
    c->file_rem = 0;
    c->mem_body = NULL;
    c->mem_body_len = 0;
    c->mem_body_off = 0;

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

    backend_ep_detach(c);
    if (backend) backend_destroy(backend);
    c->be_fd = -1;
    c->be_ep_done = 0;
    if (entry) cache_release(c->cache, entry);

    if (keep && active_conns < c->site->max_connections) {
        dl_set(c, now_ms() + (uint64_t)c->site->keepalive_timeout * 1000u);
        c->awaiting_request = 1;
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

/* Compress a fully buffered upstream HTTP response (proxy / FastCGI) into
 * gzip when negotiated by the client and beneficial. c->out holds the raw
 * status line, headers ending in CRLFCRLF, then raw body bytes. */
static void maybe_gzip_upstream_response(Conn *c) {
    const Site *site = c->site;
    const char *base, *sep, *lp;
    size_t n, hdr_total, blen;
    int status = 0, have_ct = 0, bad = 0, vary_seen = 0;
    char ctype[160];
    Buffer gz = {0}, nb = {0};

    if (!site || !site->gzip || !c->out.data) return;
    if (c->req.range.p && c->req.range.n) return;
    {
        AcceptEncoding ae;
        http_accept_encoding_parse(c->req.accept_encoding,
                                   c->req.has_accept_encoding, &ae);
        if (ae.gzip_q <= 0) return;
    }
    n = c->out.len;
    base = c->out.data;
    if (n < 17 || memcmp(base, "HTTP/1.", 7) || base[8] != ' ' ||
        base[9] < '0' || base[9] > '9' || base[10] < '0' || base[10] > '9' ||
        base[11] < '0' || base[11] > '9') return;
    status = (base[9] - '0') * 100 + (base[10] - '0') * 10 + (base[11] - '0');
    if (status != 200) return;

    sep = NULL;
    for (size_t i = 0; i + 3 < n; i++) {
        if (base[i] == '\r' && base[i + 1] == '\n' &&
            base[i + 2] == '\r' && base[i + 3] == '\n') {
            sep = base + i;
            break;
        }
    }
    if (!sep) return;
    hdr_total = (size_t)(sep - base) + 4;
    blen = n - hdr_total;
    if (blen < site->gzip_min_size || blen > site->gzip_max_size) return;

    lp = memchr(base, '\n', hdr_total);
    if (!lp) return;
    lp++;
    /* sep points at the CRLF ending the last header line (inclusive). */
    while (lp < sep) {
        const char *cr = (const char *)memchr(lp, '\r', (size_t)(sep - lp) + 1);
        const char *colon;
        Slice name, val;
        if (!cr || cr == lp || cr[1] != '\n') { bad = 1; break; }
        colon = (const char *)memchr(lp, ':', (size_t)(cr - lp));
        if (!colon) { bad = 1; break; }
        name.p = lp;
        name.n = (size_t)(colon - lp);
        val.p = colon + 1;
        val.n = (size_t)(cr - (colon + 1));
        while (val.n && (*val.p == ' ' || *val.p == '\t')) { val.p++; val.n--; }
        while (val.n && (val.p[val.n - 1] == ' ' || val.p[val.n - 1] == '\t')) val.n--;
        if (slice_ieq(name, "content-encoding") && val.n) bad = 1;
        else if (slice_ieq(name, "transfer-encoding") && val.n) bad = 1;
        else if (slice_ieq(name, "cache-control") &&
                 slice_has_token(val, "no-transform")) bad = 1;
        else if (slice_ieq(name, "content-type")) {
            size_t cl = val.n < sizeof(ctype) - 1 ? val.n : sizeof(ctype) - 1;
            memcpy(ctype, val.p, cl);
            ctype[cl] = 0;
            have_ct = 1;
        }
        lp = cr + 2;
    }
    if (bad || !have_ct || !config_gzip_mime(site, ctype)) return;

    if (mf_gzip_compress(base + hdr_total, blen, &gz, (int)site->gzip_level) != 0 ||
        !gz.len || gz.len >= blen) {
        free(gz.data);
        return;
    }

    {
        const char *first_nl = (const char *)memchr(base, '\n', hdr_total);
        size_t slen = (size_t)(first_nl - base) + 1;
        buffer_append(&nb, base, slen);
        lp = base + slen;
        while (lp < sep) {
            const char *cr = (const char *)memchr(lp, '\r', (size_t)(sep - lp) + 1);
            const char *colon;
            Slice name, val;
            if (!cr || cr <= lp || cr[1] != '\n') break;
            colon = (const char *)memchr(lp, ':', (size_t)(cr - lp));
            if (!colon) { lp = cr + 2; continue; }
            name.p = lp;
            name.n = (size_t)(colon - lp);
            val.p = colon + 1;
            val.n = (size_t)(cr - (colon + 1));
            while (val.n && (*val.p == ' ' || *val.p == '\t')) { val.p++; val.n--; }
            while (val.n && (val.p[val.n - 1] == ' ' || val.p[val.n - 1] == '\t')) val.n--;

            if (slice_ieq(name, "content-length")) {
                buffer_printf(&nb, "Content-Length: %zu\r\n", gz.len);
            } else if (slice_ieq(name, "etag") && val.n) {
                size_t vl = val.n;
                if (vl >= 2 && val.p[vl - 1] == '"' && vl + 8 < 96) {
                    char et[96];
                    memcpy(et, val.p, vl - 1);
                    memcpy(et + vl - 1, "-gzip", 5);
                    et[vl + 4] = '"';
                    et[vl + 5] = 0;
                    buffer_printf(&nb, "ETag: %s\r\n", et);
                } else {
                    buffer_append(&nb, lp, (size_t)(cr - lp));
                    buffer_puts(&nb, "\r\n");
                }
            } else if (slice_ieq(name, "vary")) {
                vary_seen = 1;
                if (slice_has_token(val, "accept-encoding") ||
                    slice_has_token(val, "*")) {
                    buffer_append(&nb, lp, (size_t)(cr - lp));
                    buffer_puts(&nb, "\r\n");
                } else {
                    buffer_puts(&nb, "Vary: ");
                    buffer_append(&nb, val.p, val.n);
                    buffer_puts(&nb, ", Accept-Encoding\r\n");
                }
            } else {
                buffer_append(&nb, lp, (size_t)(cr - lp));
                buffer_puts(&nb, "\r\n");
            }
            lp = cr + 2;
        }
    }
    buffer_puts(&nb, "Content-Encoding: gzip\r\n");
    if (!vary_seen) buffer_puts(&nb, "Vary: Accept-Encoding\r\n");
    buffer_puts(&nb, "\r\n");
    buffer_append(&nb, gz.data, gz.len);
    if (nb.len) {
        size_t new_blen = gz.len;
        c->fast_valid = 0;
        c->fast_sending = 0;
        buffer_free(&c->out);
        c->out = nb;
        c->file_rem = 0;
        c->file_off = 0;
        c->ctl_bytes = new_blen;
    } else {
        buffer_free(&nb);
    }
    free(gz.data);
}

static void handle_backend_done(Conn *c) {
    if (c->is_h2 && c->backend && backend_streams(c->backend)) {
        /* Streaming SSE over h2 ends via h2_drive_active without closing TCP. */
        return;
    }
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
        backend_ep_detach(c);
        c->fast_valid = 0;
        c->fast_sending = 0;
        c->fast_send_off = 0;
        buffer_clear(&c->out);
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
        maybe_gzip_upstream_response(c);
        gateway_filter_response(c);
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

static void handle_write_body(Conn *c) {
    if (c->state != 1 && c->state != 2) return;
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
            while (c->file_rem > 0) {
                if (!c->out.len) {
                    char tmp[16384];
                    size_t want = c->file_rem < sizeof(tmp) ? (size_t)c->file_rem : sizeof(tmp);
                    ssize_t n = pread(c->entry->file, tmp, want,
                                      (off_t)c->file_off);
                    if (n > 0) {
                        if (buffer_append(&c->out, tmp, (size_t)n)) {
                            conn_close(c);
                            return;
                        }
                        c->file_off += (uint64_t)n;
                        c->file_rem -= (uint64_t)n;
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
            if (!c->tcp_corked) {
                int cork = 1;
                setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &cork,
                           sizeof(cork));
                c->tcp_corked = 1;
            }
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
            if (c->file_rem == 0) {
                int cork = 0;
                setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &cork,
                           sizeof(cork));
                c->tcp_corked = 0;
                finish_request(c); /* file/range fully streamed (or HEAD) */
                return;
            }
            {
                /* Direct nonblocking sendfile loop: the kernel copies from
                 * the cached fd to the socket without per-chunk pipe
                 * round trips. On EAGAIN resume when EPOLLOUT fires. */
                for (;;) {
                    off_t soff = (off_t)c->file_off;
                    size_t cnt = c->file_rem > (4u * 1024u * 1024u)
                                     ? (4u * 1024u * 1024u)
                                     : (size_t)c->file_rem;
                    n = sendfile(c->fd, (int)c->entry->file, &soff, cnt);
                    if (MF_LIKELY(n > 0)) {
                        c->file_off += (uint64_t)n;
                        c->file_rem -= (uint64_t)n;
                        if (c->file_rem == 0) {
                            int cork = 0;
                            setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &cork,
                                       sizeof(cork));
                            c->tcp_corked = 0;
                            finish_request(c);
                            return;
                        }
                        continue;
                    }
                    if (MF_UNLIKELY(n == 0)) {
                        int cork = 0;
                        setsockopt(c->fd, IPPROTO_TCP, TCP_CORK, &cork,
                                   sizeof(cork));
                        c->tcp_corked = 0;
                        finish_request(c);
                        return;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        conn_update(c);
                        return;
                    }
                    conn_close(c);
                    return;
                }
            }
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
            if (!c->backend) {
                conn_close(c);
                return;
            }
            int r = backend_event(c->backend, BEV_WRITE);
            if (r == 1) {
                handle_backend_done(c);
                return;
            }
            if (r == BEV_RECONNECT) {
                c->be_fd = backend_fd(c->backend);
                c->be_ep_done = 0;
                backend_update(c);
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
        if (c->state == 2 && !c->tls && c->fast_sending) {
            while (c->fast_send_off < c->out.len) {
                ssize_t w = write(c->fd, c->out.data + c->fast_send_off,
                                  c->out.len - c->fast_send_off);
                if (w > 0) {
                    c->fast_send_off += (size_t)w;
                    continue;
                }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    conn_update(c);
                    return;
                }
                conn_close(c);
                return;
            }
            c->fast_sending = 0;
            c->fast_send_off = 0;
            c->out.len = 0;
            finish_request(c);
            return;
        }
        if (c->state == 2 && !c->tls && c->mem_body) {
            /* Header + cached body via writev, avoiding a 1 KiB+ memcpy. */
            for (;;) {
                struct iovec iov[2];
                int iovcnt = 0;
                ssize_t w;
                if (!c->out.len && c->mem_body_off >= c->mem_body_len)
                    break;
                if (c->out.len) {
                    iov[iovcnt].iov_base = c->out.data;
                    iov[iovcnt].iov_len = c->out.len;
                    iovcnt++;
                }
                if (c->mem_body_off < c->mem_body_len) {
                    iov[iovcnt].iov_base =
                        (void *)(c->mem_body + c->mem_body_off);
                    iov[iovcnt].iov_len = c->mem_body_len - c->mem_body_off;
                    iovcnt++;
                }
                w = writev(c->fd, iov, iovcnt);
                if (w > 0) {
                    size_t uw = (size_t)w;
                    if (c->out.len) {
                        if (uw < c->out.len) {
                            memmove(c->out.data, c->out.data + uw,
                                    c->out.len - uw);
                            c->out.len -= uw;
                            uw = 0;
                        } else {
                            uw -= c->out.len;
                            c->out.len = 0;
                            if (c->out.data) c->out.data[0] = 0;
                        }
                    }
                    if (uw) c->mem_body_off += uw;
                    continue;
                }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    conn_update(c);
                    return;
                }
                conn_close(c);
                return;
            }
            c->mem_body = NULL;
            c->mem_body_len = 0;
            c->mem_body_off = 0;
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

static void handle_write(Conn *c) {
    if (!c || c->write_active) return;
    c->write_active = 1;
    handle_write_body(c);
    c->write_active = 0;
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
    /* Accepted TCP sockets inherit TCP_NODELAY (no per-accept setsockopt). */
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef TCP_DEFER_ACCEPT
    {
        /* Wait for the first request bytes before waking accept(); HTTP
         * clients send immediately, so this only removes empty wakeups. */
        int defer = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &defer, sizeof(defer));
    }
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

/* Recompute listener default sites after a config reload changed
 * server_name/default_server entries. */
static void refresh_listener_defaults(void) {
    unsigned k, i, j;
    for (k = 0; k < listener_count; k++) {
        int found = 0;
        listeners[k].default_site = listeners[k].first_site;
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

/* ---------- QUIC over UDP (RFC 9000/9001 ingress: VN, Retry, anti-amplification) ----------
 *
 * Minimal QUIC v1 UDP listener layer: binds each distinct quic_listen address
 * as a nonblocking UDP socket (SO_REUSEPORT across workers), parses incoming
 * long headers, answers unsupported versions with Version Negotiation, and
 * answers valid v1 Initial packets from unvalidated addresses with a Retry
 * packet carrying a stateless token (HMAC-style keyed digest over our CID,
 * client address and timestamp). A retried Initial with a valid token marks
 * the connection address-validated; TLS CRYPTO handling is wired on top of
 * this layer in a later step. Bounded per-worker CID table + idle expiry. */

#define MF_QUIC_UDP_MAX_CONNS 256
#define MF_QUIC_SCID_LEN 8
#define MF_QUIC_TOKEN_LEN 24
#define MF_QUIC_RETRY_MAX_AGE_MS 60000ull

typedef struct {
    int fd;
    Address address;
    unsigned first_site;
    uint64_t site_mask;
} QuicListener;

typedef struct QuicHs QuicHs;
static void quic_hs_free(QuicHs *hs);

/* Per-stream HTTP/3 request context for asynchronously dispatched backend
 * routes (proxy, FastCGI and RFC 9220 WebSocket-over-HTTP/3 CONNECT). */
typedef struct QuicH3Req {
    struct QuicH3Req *next;
    QuicHs *hs;
    int li;
    uint64_t stream_id;
    const Site *site;
    int kind;                /* 0 = proxy/FastCGI, 1 = WebSocket tunnel */
    int fd;
    int ep_done;
    int done;
    int freeing;
    int streaming;           /* streaming HTTP/1 response head in progress */
    int head_parsed;
    int stream_fin_sent;
    Buffer head;             /* streamed upstream response head accumulation */
    Buffer outbuf;
    size_t outbuf_off;
    int in_flush;
    Conn rc;                 /* request context passed to backend_create */
    Backend *backend;
    WsTunnel *ws;
    MfClient io;
    Buffer inbuf;            /* WebSocket client -> backend bytes */
    size_t inbuf_off;
    int in_eof;
    int ws_done;
    char *req_arena;         /* stable copies of rc.req slices */
    uint64_t deadline;
} QuicH3Req;

#define MF_QUIC_MAX_ISSUED_CIDS 8
typedef struct {
    int used;
    uint64_t seq;
    uint8_t cid[20];
    size_t cid_len;
    uint8_t reset_token[16];
} QuicIssuedCid;

typedef struct {
    int in_use;
    uint8_t scid[20];       /* server-chosen CID (client's next DCID) */
    size_t scid_len;
    int scid_retired;
    uint8_t odcid[20];      /* original DCID from client's first Initial */
    size_t odcid_len;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    uint64_t last_ms;
    uint64_t idle_ms;
    QuicAntiAmplification aa;
    int address_validated;
    QuicHs *hs;             /* handshake state after Retry validation */
    QuicIssuedCid cids[MF_QUIC_MAX_ISSUED_CIDS];
    uint64_t next_cid_seq;
    uint64_t cid_limit;     /* peer active_connection_id_limit */
} QuicUdpConn;

static QuicListener quic_listeners[16];
static unsigned quic_listener_count;
static QuicUdpConn quic_udp_conns[MF_QUIC_UDP_MAX_CONNS];
static uint8_t quic_secret[32];
static int quic_secret_ok;
static int quic_shutdown_active;
static uint64_t quic_shutdown_deadline;
static void quic_hs_free(QuicHs *hs);
static void quic_udp_begin_shutdown(uint64_t deadline);
static unsigned quic_udp_shutdown_pending(void);
static void quic_udp_drain_shutdown(uint64_t now_ms);

static int mf_random_bytes(void *out, size_t len) {
    uint8_t *p = (uint8_t *)out;
    size_t off = 0, i;
#ifdef __linux__
    while (off < len) {
        ssize_t n = getrandom(p + off, len - off, 0);
        if (n > 0) { off += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (off == len) return 0;
#endif
    {
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            for (i = 0; i < len; i++) p[i] = (uint8_t)(now_ms() >> (i % 8 * 8) ^ (i * 131));
            return 0;
        }
        while (off < len) {
            ssize_t n = read(fd, p + off, len - off);
            if (n > 0) { off += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        close(fd);
        return off == len ? 0 : -1;
    }
}

static void quic_secret_init(void) {
    if (mf_random_bytes(quic_secret, sizeof(quic_secret)) == 0)
        quic_secret_ok = 1;
}

static void quic_send_to(int fd, const struct sockaddr_storage *to,
                         socklen_t tolen, const uint8_t *buf, size_t len);

/* RFC 9000 §10.3.2: deterministic per-CID stateless reset token derived from
 * the worker-shared static secret. */
static void quic_stateless_reset_token(uint8_t out[16],
                                       const uint8_t *cid, size_t cid_len) {
    uint8_t prk[32];
    size_t prk_len = sizeof(prk);
    if (!quic_secret_ok)
        memset(quic_secret, 0, sizeof(quic_secret));
    (void)quic_tls_hkdf_extract(QUIC_HASH_SHA256, cid, cid_len,
                                quic_secret, sizeof(quic_secret),
                                prk, &prk_len);
    memcpy(out, prk, 16);
}

/* Send a stateless reset (RFC 9000 §10.3): 01xxxxxx first byte, random
 * padding bytes, and the 16-byte reset token for the packet's DCID. Always
 * smaller than the triggering datagram and rate limited. */
static int quic_send_stateless_reset(int li, const struct sockaddr_storage *src,
                                     socklen_t srclen, const uint8_t *cid,
                                     size_t cid_len, size_t in_len) {
    static uint64_t win_ms;
    static unsigned sent;
    uint64_t now = now_ms();
    uint8_t pkt[64], rnd[64], token[16];
    size_t rlen;
    if (in_len < 22 || cid_len == 0 || cid_len > 20) return 0;
    rlen = in_len - 1;
    if (rlen > sizeof(pkt)) rlen = sizeof(pkt);
    if (rlen < 21) rlen = 21;
    if (rlen >= in_len) return 0;
    if (!win_ms || now - win_ms >= 1000) {
        win_ms = now;
        sent = 0;
    }
    if (sent >= 128) return 0;
    if (mf_random_bytes(rnd, rlen) != 0) {
        size_t i;
        for (i = 0; i < rlen; i++) rnd[i] = (uint8_t)((i * 131 + now) & 0xff);
    }
    pkt[0] = (uint8_t)((rnd[0] & 0x3fu) | 0x40u);
    if (rlen > 1) memcpy(pkt + 1, rnd + 1, rlen - 1);
    quic_stateless_reset_token(token, cid, cid_len);
    memcpy(pkt + rlen - 16, token, 16);
    quic_send_to(quic_listeners[li].fd, src, srclen, pkt, rlen);
    sent++;
    return 1;
}

static int make_quic_listener(const Address *address) {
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
    fd = socket(storage.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("socket(udp)");
        exit(1);
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    {
        int bufsz = 1024 * 1024;
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
    }
    if (bind(fd, (struct sockaddr *)&storage, addrlen)) {
        perror("bind(udp)");
        exit(1);
    }
    return fd;
}

static void add_quic_listener_address(const Address *address, unsigned site) {
    unsigned k;
    for (k = 0; k < quic_listener_count; k++) {
        if (address_equal(&quic_listeners[k].address, address)) {
            quic_listeners[k].site_mask |= (uint64_t)1 << site;
            return;
        }
    }
    if (quic_listener_count == (sizeof(quic_listeners) / sizeof(quic_listeners[0]))) {
        fprintf(stderr, "too many quic_listen addresses\n");
        exit(1);
    }
    quic_listeners[quic_listener_count].address = *address;
    quic_listeners[quic_listener_count].first_site = site;
    quic_listeners[quic_listener_count].site_mask = (uint64_t)1 << site;
    quic_listeners[quic_listener_count].fd = -1;
    quic_listener_count++;
}

static void build_quic_listeners(void) {
    unsigned i, j;
    quic_listener_count = 0;
    for (i = 0; i < cfg.site_count; i++)
        for (j = 0; j < cfg.sites[i].quic_listen_count; j++)
            add_quic_listener_address(&cfg.sites[i].quic_listen[j], i);
}

static int quic_peer_equal(const struct sockaddr_storage *a,
                           const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port &&
               x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(x->sin6_addr.s6_addr, y->sin6_addr.s6_addr, 16) == 0;
    }
    return 0;
}

/* Token = 8-byte big-endian timestamp || 16-byte keyed digest over
 * (scid, client IP, client port, timestamp). Keyed with the pre-fork
 * per-process secret via backend HKDF-Extract (SHA-256), so every worker
 * validates every other worker's Retry token. */
static void quic_make_token(uint8_t out[MF_QUIC_TOKEN_LEN],
                            const uint8_t *scid, size_t scid_len,
                            const struct sockaddr_storage *peer,
                            uint64_t ts_ms) {
    uint8_t ikm[128];
    uint8_t prk[32];
    size_t prk_len = sizeof(prk);
    size_t n = 0;
    int i;
    for (i = 0; i < 8; i++) out[i] = (uint8_t)(ts_ms >> ((7 - i) * 8));
    if (scid_len > 20) scid_len = 20;
    memcpy(ikm + n, scid, scid_len); n += scid_len;
    if (peer->ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)peer;
        memcpy(ikm + n, &a6->sin6_addr, 16); n += 16;
        ikm[n++] = (uint8_t)(ntohs(a6->sin6_port) >> 8);
        ikm[n++] = (uint8_t)(ntohs(a6->sin6_port) & 0xff);
    } else {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)peer;
        memcpy(ikm + n, &a4->sin_addr, 4); n += 4;
        ikm[n++] = (uint8_t)(ntohs(a4->sin_port) >> 8);
        ikm[n++] = (uint8_t)(ntohs(a4->sin_port) & 0xff);
    }
    for (i = 0; i < 8; i++) ikm[n++] = out[i];
    memset(prk, 0, sizeof(prk));
    if (quic_secret_ok) {
        (void)quic_tls_hkdf_extract(QUIC_HASH_SHA256, ikm, n,
                                    quic_secret, sizeof(quic_secret),
                                    prk, &prk_len);
    }
    memcpy(out + 8, prk, MF_QUIC_TOKEN_LEN - 8);
}

static int quic_check_token(const uint8_t *tok, size_t tok_len,
                            const uint8_t *scid, size_t scid_len,
                            const struct sockaddr_storage *peer,
                            uint64_t now, uint64_t max_age_ms) {
    uint64_t ts = 0;
    uint8_t expect[MF_QUIC_TOKEN_LEN];
    unsigned diff = 0;
    int i;
    if (tok_len != MF_QUIC_TOKEN_LEN || !quic_secret_ok) return 0;
    for (i = 0; i < 8; i++) ts = (ts << 8) | tok[i];
    if (ts > now || now - ts > max_age_ms) return 0;
    quic_make_token(expect, scid, scid_len, peer, ts);
    for (i = 0; i < MF_QUIC_TOKEN_LEN; i++)
        diff |= (unsigned)(expect[i] ^ tok[i]);
    return diff == 0;
}

/* RFC 9001 §5.8 Retry integrity key/nonce (QUIC v1). */
static const uint8_t quic_retry_key[16] = {
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
    0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e
};
static const uint8_t quic_retry_nonce[12] = {
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b,
    0xf2, 0x23, 0x98, 0x25, 0xbb
};

static void quic_udp_alloc_init(QuicUdpConn *c) {
    c->next_cid_seq = 1;
    c->cid_limit = 2;
}

static QuicUdpConn *quic_udp_alloc(uint64_t now, uint64_t idle_ms) {
    unsigned i;
    QuicUdpConn *oldest = NULL;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        if (!quic_udp_conns[i].in_use) {
            memset(&quic_udp_conns[i], 0, sizeof(quic_udp_conns[i]));
            quic_udp_conns[i].last_ms = now;
            quic_udp_conns[i].idle_ms = idle_ms;
            quic_udp_alloc_init(&quic_udp_conns[i]);
            return &quic_udp_conns[i];
        }
        if (!oldest || quic_udp_conns[i].last_ms < oldest->last_ms)
            oldest = &quic_udp_conns[i];
    }
    if (!oldest) return NULL;
    if (oldest->hs) { quic_hs_free(oldest->hs); oldest->hs = NULL; }
    memset(oldest, 0, sizeof(*oldest));
    oldest->last_ms = now;
    oldest->idle_ms = idle_ms;
    quic_udp_alloc_init(oldest);
    return oldest;
}

static void quic_udp_sweep(uint64_t now) {
    unsigned i;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        if (quic_udp_conns[i].in_use &&
            now - quic_udp_conns[i].last_ms > quic_udp_conns[i].idle_ms) {
            if (quic_udp_conns[i].hs) {
                quic_hs_free(quic_udp_conns[i].hs);
                quic_udp_conns[i].hs = NULL;
            }
            quic_udp_conns[i].in_use = 0;
        }
    }
}

static void quic_send_to(int fd, const struct sockaddr_storage *to,
                         socklen_t tolen, const uint8_t *buf, size_t len) {
    ssize_t n;
    do {
        n = sendto(fd, buf, len, 0, (const struct sockaddr *)to, tolen);
    } while (n < 0 && errno == EINTR);
}

static size_t quic_build_vn(uint8_t *out, size_t cap,
                            const uint8_t *dcid, size_t dcid_len,
                            const uint8_t *scid, size_t scid_len) {
    size_t off = 0;
    if (dcid_len > 20 || scid_len > 20) return 0;
    if (cap < 1 + 4 + 1 + dcid_len + 1 + scid_len + 4) return 0;
    out[off++] = 0x80;
    out[off++] = 0; out[off++] = 0; out[off++] = 0; out[off++] = 0;
    out[off++] = (uint8_t)dcid_len;
    if (dcid_len) memcpy(out + off, dcid, dcid_len);
    off += dcid_len;
    out[off++] = (uint8_t)scid_len;
    if (scid_len) memcpy(out + off, scid, scid_len);
    off += scid_len;
    out[off++] = 0; out[off++] = 0; out[off++] = 0; out[off++] = QUIC_VERSION_V1;
    return off;
}

/* ---------- QUIC TLS 1.3 handshake state (RFC 9001 §4-5) ---------- */

typedef struct QuicCryptoRetx QuicCryptoRetx;
struct QuicCryptoRetx {
    uint64_t offset;
    uint8_t *base;
    const uint8_t *data;
    size_t len;
    QuicCryptoRetx *next;
};

typedef struct QuicSentRec QuicSentRec;
struct QuicSentRec {
    int space;
    int level;
    uint8_t *payload;
    size_t len;
    int payload_pooled;
};

typedef struct QuicDgramItem QuicDgramItem;
struct QuicDgramItem {
    uint8_t *data;
    size_t len;
    QuicDgramItem *next;
};

typedef struct QuicTxItem QuicTxItem;
struct QuicTxItem {
    uint64_t stream_id;
    uint64_t offset;
    const uint8_t *data;
    size_t len;
    int fin;
    int retransmit;          /* queued from loss recovery: exempt from flow control */
    uint8_t *base;           /* allocation backing data */
    QuicTxItem *next;
};

/* Per-stream send state: next queued offset, highest offset put on the wire,
 * peer-advertised stream credit and whether FIN has been queued. */
typedef struct {
    int used;
    int fin_queued;
    int cancelled;
    uint64_t id;
    uint64_t off;            /* queued end offset */
    uint64_t sent;           /* highest offset sent on the wire */
    uint64_t max;            /* peer flow-control limit */
} QuicTxStream;

typedef struct {
    QuicHs *hs;
    QuicUdpConn *c;
    int li;
} QuicH3Ctx;

static void quic_h3_req_free_all(QuicHs *hs);
static int quic_h3_reqs_pump(QuicHs *hs);
static void quic_h3_req_event(QuicH3Req *r, uint32_t evts);
static void quic_h3_reqs_tick(QuicHs *hs, uint64_t now_ms);

struct QuicHs {
    MfQuicTls *qtls;
    int done;
    int failed;
    uint8_t peer_scid[20];   /* client's SCID: DCID for our packets */
    size_t peer_scid_len;
    /* Packet number spaces: 0 = Initial, 1 = Handshake, 2 = Application */
    uint64_t next_pn[3];
    int have_rx_pn[3];
    uint64_t largest_rx_pn[3];
    QuicAckState ack[3];
    /* Protection keys per encryption level (MF_QUIC_ENC_*). */
    int have_read[4], have_write[4];
    QuicPacketKeys read_keys[4], write_keys[4];
    /* CRYPTO streams: receive reassembly + outbound CRYPTO bytes. */
    QuicCryptoStream rx[4];
    Buffer tx[4];
    uint64_t tx_off[4];
    int send_handshake_done;
    int handshake_done_sent;
    int peer_tp_ok;
    /* HTTP/3 application layer + outbound 1-RTT STREAM frame queue. */
    QuicStreamSet streams;
    H3Conn *h3;
    QuicH3Ctx h3ctx;
    int h3_started;
    uint64_t h3_error;
    QuicTxItem *tx_head, *tx_tail;
    size_t tx_bytes;
    Buffer ctrl;            /* queued 1-RTT control frames (MAX_DATA, ...) */
    QuicTxStream tx_streams[256];
    QuicTxStream *tx_stream_cache;
    uint64_t tx_max_data;  /* peer connection-level receive limit */
    uint64_t tx_data_sent;  /* unique stream bytes put on the wire */
    QuicTransportParams peer_tp;
    QuicDgramItem *dg_head, *dg_tail;
    size_t dg_bytes;
    QuicRecovery recovery;
    QuicCryptoRetx *crypto_retx_head[4], *crypto_retx_tail[4];
    int spaces_discarded;
    int pending_ping[3];
    int have_app_read;
    uint64_t max_streams_bidi; /* peer-open bidi stream limit granted so far */
    QuicH3Req *h3_reqs;      /* active async HTTP/3 backend/WS streams */
    /* RFC 9001 §6 1-RTT key update state (HP key unchanged across updates). */
    uint8_t app_read_secret[48], app_write_secret[48];
    uint8_t app_next_read_secret[48];
    size_t app_read_secret_len, app_write_secret_len;
    int app_read_hash, app_read_aead, app_write_hash, app_write_aead;
    int app_keys_ready, app_phase;
    QuicPacketKeys app_prev_read_keys, app_next_read_keys;
    int app_have_prev_read, app_have_next_read, app_prev_phase;
    uint64_t app_tx_packets, write_phase_first_pn;
    uint64_t app_last_update_us;
    int write_phase_acked;
    /* Graceful shutdown drain state. */
    int draining;
    uint64_t drain_deadline;
    /* Transport-level connection error (RFC 9000 §20.1). */
    uint64_t conn_error;
    /* Issued peer-facing CIDs and received peer CID set (RFC 9000 §5.1). */
    int cids_issued;
    struct {
        int used;
        uint64_t seq;
        uint8_t cid[20];
        size_t cid_len;
    } peer_cids[8];
    uint64_t peer_cur_seq;
    uint64_t peer_retire_prior_to;
};

static MfPool g_quic_sent_pool, g_quic_tx_pool, g_quic_dg_pool;
static MfSlab g_quic_sent_payload_slab;
static int g_quic_pools_state; /* 0 uninit, 1 ready, -1 failed */
#define QUIC_SENT_PAYLOAD_MAX 1400u

static int quic_pools_init(void) {
    if (g_quic_pools_state) return g_quic_pools_state == 1 ? 0 : -1;
    if (mf_pool_init(&g_quic_sent_pool, sizeof(QuicSentRec), 64, 32) != 0 ||
        mf_pool_init(&g_quic_tx_pool, sizeof(QuicTxItem), 64, 64) != 0 ||
        mf_pool_init(&g_quic_dg_pool, sizeof(QuicDgramItem), 64, 32) != 0 ||
        mf_slab_init(&g_quic_sent_payload_slab, QUIC_SENT_PAYLOAD_MAX, 16,
                     32) != 0) {
        g_quic_pools_state = -1;
        return -1;
    }
    g_quic_pools_state = 1;
    return 0;
}

static QuicSentRec *quic_sent_rec_alloc(void) {
    if (quic_pools_init() != 0) return NULL;
    return mf_pool_alloc(&g_quic_sent_pool);
}

static void quic_sent_rec_free(QuicSentRec *rec) {
    if (!rec) return;
    if (rec->payload_pooled) {
        mf_slab_free(&g_quic_sent_payload_slab, rec->payload);
    } else {
        free(rec->payload);
    }
    rec->payload = NULL;
    rec->payload_pooled = 0;
    if (g_quic_pools_state == 1) mf_pool_free(&g_quic_sent_pool, rec);
    else free(rec);
}

static QuicTxItem *quic_tx_item_alloc(void) {
    if (quic_pools_init() != 0) return NULL;
    return mf_pool_alloc(&g_quic_tx_pool);
}

static void quic_tx_item_free(QuicTxItem *it) {
    if (!it) return;
    free(it->base);
    it->base = NULL;
    if (g_quic_pools_state == 1) mf_pool_free(&g_quic_tx_pool, it);
    else free(it);
}

static QuicDgramItem *quic_dg_item_alloc(void) {
    if (quic_pools_init() != 0) return NULL;
    return mf_pool_alloc(&g_quic_dg_pool);
}

static void quic_dg_item_free(QuicDgramItem *dg) {
    if (!dg) return;
    free(dg->data);
    dg->data = NULL;
    if (g_quic_pools_state == 1) mf_pool_free(&g_quic_dg_pool, dg);
    else free(dg);
}

static void quic_hs_free(QuicHs *hs) {
    size_t i;
    QuicTxItem *it;
    if (!hs) return;
    if (hs->qtls) mf_quic_tls_destroy(hs->qtls);
    if (hs->h3_reqs) quic_h3_req_free_all(hs);
    if (hs->h3) h3_conn_destroy(hs->h3);
    for (i = 0; i < 4; i++) buffer_free(&hs->tx[i]);
    buffer_free(&hs->ctrl);
    it = hs->tx_head;
    while (it) {
        QuicTxItem *next = it->next;
        quic_tx_item_free(it);
        it = next;
    }
    {
        QuicDgramItem *dg = hs->dg_head;
        while (dg) {
            QuicDgramItem *next = dg->next;
            quic_dg_item_free(dg);
            dg = next;
        }
    }
    for (i = 0; i < 4; i++) {
        QuicCryptoRetx *cr = hs->crypto_retx_head[i];
        while (cr) {
            QuicCryptoRetx *next = cr->next;
            free(cr->base);
            free(cr);
            cr = next;
        }
    }
    for (i = 0; i < hs->recovery.sent_count; i++) {
        if (hs->recovery.sent[i].user) {
            QuicSentRec *rec = (QuicSentRec *)(uintptr_t)hs->recovery.sent[i].user;
            quic_sent_rec_free(rec);
            hs->recovery.sent[i].user = 0;
        }
    }
    free(hs);
}

/* ---------- connection ID management (RFC 9000 §5.1, §19.15-19.16) ---------- */

static unsigned quic_conn_active_cids(const QuicUdpConn *c) {
    unsigned n = (c && !c->scid_retired) ? 1 : 0, i;
    if (!c) return 0;
    for (i = 0; i < MF_QUIC_MAX_ISSUED_CIDS; i++)
        if (c->cids[i].used) n++;
    return n;
}

static int quic_conn_cid_in_use(const QuicUdpConn *c, const uint8_t *cid,
                                size_t len) {
    unsigned i;
    if (!c || !cid || len == 0) return 1;
    if (!c->scid_retired && c->scid_len == len &&
        memcmp(c->scid, cid, len) == 0)
        return 1;
    for (i = 0; i < MF_QUIC_MAX_ISSUED_CIDS; i++) {
        const QuicIssuedCid *e = &c->cids[i];
        if (e->used && e->cid_len == len && memcmp(e->cid, cid, len) == 0)
            return 1;
    }
    return 0;
}

/* Issue one NEW_CONNECTION_ID (with deterministic stateless reset token)
 * while the peer's active_connection_id_limit permits another active CID. */
static int quic_issue_one_cid(QuicUdpConn *c, QuicHs *hs) {
    uint8_t cid[20], frame[64];
    int slot = -1, n, tries;
    unsigned i;
    uint64_t seq;
    if (!c || !hs || !hs->peer_tp_ok) return -1;
    if (quic_conn_active_cids(c) >= (unsigned)c->cid_limit) return 0;
    for (i = 0; i < MF_QUIC_MAX_ISSUED_CIDS; i++)
        if (!c->cids[i].used) { slot = (int)i; break; }
    if (slot < 0) return 0;
    if (c->scid_len == 0 || c->scid_len > sizeof(cid)) return -1;
    for (tries = 0; tries < 8; tries++) {
        if (mf_random_bytes(cid, c->scid_len) != 0) return -1;
        if (!quic_conn_cid_in_use(c, cid, c->scid_len)) break;
    }
    if (tries >= 8) return -1;
    seq = c->next_cid_seq;
    {
        uint8_t tok[16];
        quic_stateless_reset_token(tok, cid, c->scid_len);
        n = quic_frame_encode_new_connection_id(frame, sizeof(frame), seq, 0,
                                                cid, c->scid_len, tok);
        if (n <= 0 || hs->ctrl.len + (size_t)n > 900) return -1;
        if (buffer_append(&hs->ctrl, frame, (size_t)n) != 0) return -1;
        c->next_cid_seq++;
        c->cids[slot].used = 1;
        c->cids[slot].seq = seq;
        c->cids[slot].cid_len = c->scid_len;
        memcpy(c->cids[slot].cid, cid, c->scid_len);
        memcpy(c->cids[slot].reset_token, tok, 16);
    }
    return 1;
}

static void quic_issue_cids(QuicUdpConn *c, QuicHs *hs) {
    while (quic_conn_active_cids(c) < (unsigned)c->cid_limit) {
        if (quic_issue_one_cid(c, hs) <= 0) break;
    }
}

/* Process RETIRE_CONNECTION_ID for one of our server-issued CIDs.
 * Returns 1 retired, 0 duplicate/already retired, -1 protocol violation. */
static int quic_local_cid_retire(QuicUdpConn *c, uint64_t seq) {
    unsigned i;
    if (!c) return -1;
    if (seq == 0) {
        if (c->scid_retired) return 0;
        c->scid_retired = 1;
        return 1;
    }
    for (i = 0; i < MF_QUIC_MAX_ISSUED_CIDS; i++) {
        QuicIssuedCid *e = &c->cids[i];
        if (e->used && e->seq == seq) {
            e->used = 0;
            return 1;
        }
    }
    if (seq < c->next_cid_seq) return 0; /* duplicate/retired */
    return -1;                            /* never issued */
}

/* Process peer NEW_CONNECTION_ID: track the peer's CIDs, honor
 * retire_prior_to by retiring old peer CIDs and switching the destination CID.
 * Returns 0 success, -1 protocol violation. */
static int quic_peer_new_cid(QuicHs *hs, const QuicFrame *f) {
    int slot = -1, existing = -1;
    unsigned i;
    if (!hs || !f || f->data_len == 0 || f->data_len > 20) return -1;
    for (i = 0; i < 8; i++) {
        if (!hs->peer_cids[i].used) { if (slot < 0) slot = (int)i; continue; }
        if (hs->peer_cids[i].seq == f->seq) { existing = (int)i; break; }
    }
    if (existing >= 0) {
        if (hs->peer_cids[existing].cid_len != f->data_len ||
            memcmp(hs->peer_cids[existing].cid, f->data, f->data_len) != 0)
            return -1;
    } else if (f->seq >= hs->peer_retire_prior_to) {
        if (slot < 0) return 0; /* table full: ignore extra CIDs */
        hs->peer_cids[slot].used = 1;
        hs->peer_cids[slot].seq = f->seq;
        hs->peer_cids[slot].cid_len = f->data_len;
        memcpy(hs->peer_cids[slot].cid, f->data, f->data_len);
    }
    if (f->retire_prior_to > hs->peer_retire_prior_to) {
        uint64_t best_seq = UINT64_MAX;
        int best = -1;
        hs->peer_retire_prior_to = f->retire_prior_to;
        for (i = 0; i < 8; i++) {
            if (!hs->peer_cids[i].used) continue;
            if (hs->peer_cids[i].seq < f->retire_prior_to) {
                uint8_t fb[16];
                int fn = quic_frame_encode_retire_connection_id(
                    fb, sizeof(fb), hs->peer_cids[i].seq);
                if (fn > 0 && hs->ctrl.len + (size_t)fn <= 900)
                    (void)buffer_append(&hs->ctrl, fb, (size_t)fn);
                hs->peer_cids[i].used = 0;
            } else if (hs->peer_cids[i].seq < best_seq) {
                best_seq = hs->peer_cids[i].seq;
                best = (int)i;
            }
        }
        if (best < 0) return -1;
        if (best_seq != hs->peer_cur_seq) {
            hs->peer_cur_seq = best_seq;
            hs->peer_scid_len = hs->peer_cids[best].cid_len;
            memcpy(hs->peer_scid, hs->peer_cids[best].cid,
                   hs->peer_scid_len);
        }
    }
    return 0;
}

static void quic_hs_prepare_next_read(QuicHs *hs) {
    QuicPacketKeys nk;
    uint8_t ns[48];
    if (!hs || hs->app_have_next_read || !hs->app_read_secret_len) return;
    nk = hs->read_keys[MF_QUIC_ENC_APPDATA];
    if (quic_update_packet_keys(hs->app_read_hash, hs->app_read_aead,
                                hs->app_read_secret, hs->app_read_secret_len,
                                ns, &nk) != 0)
        return;
    hs->app_next_read_keys = nk;
    memcpy(hs->app_next_read_secret, ns, sizeof(ns));
    hs->app_have_next_read = 1;
}

static int quic_hs_advance_app_keys(QuicHs *hs) {
    QuicPacketKeys nwk;
    uint8_t nws[48];
    size_t hlen;
    if (!hs || !hs->app_keys_ready) return -1;
    quic_hs_prepare_next_read(hs);
    if (!hs->app_have_next_read) return -1;
    hlen = hs->app_read_hash == QUIC_HASH_SHA256 ? 32 : 48;
    hs->app_prev_read_keys = hs->read_keys[MF_QUIC_ENC_APPDATA];
    hs->app_prev_phase = hs->app_phase;
    hs->app_have_prev_read = 1;
    hs->read_keys[MF_QUIC_ENC_APPDATA] = hs->app_next_read_keys;
    memcpy(hs->app_read_secret, hs->app_next_read_secret, hlen);
    hs->app_read_secret_len = hlen;
    hlen = hs->app_write_hash == QUIC_HASH_SHA256 ? 32 : 48;
    nwk = hs->write_keys[MF_QUIC_ENC_APPDATA];
    if (quic_update_packet_keys(hs->app_write_hash, hs->app_write_aead,
                                hs->app_write_secret, hs->app_write_secret_len,
                                nws, &nwk) != 0)
        return -1;
    hs->write_keys[MF_QUIC_ENC_APPDATA] = nwk;
    memcpy(hs->app_write_secret, nws, hlen);
    hs->app_write_secret_len = hlen;
    hs->app_phase ^= 1;
    hs->app_have_next_read = 0;
    quic_hs_prepare_next_read(hs);
    hs->write_phase_first_pn = hs->next_pn[2];
    hs->write_phase_acked = 0;
    hs->app_tx_packets = 0;
    hs->app_last_update_us = now_us();
    return 0;
}

#define QUIC_KEY_UPDATE_PACKET_INTERVAL 4096u

static int quic_hs_unprotect_app(QuicHs *hs, const uint8_t *pkt,
                                 size_t pkt_len, int pn_offset,
                                 uint8_t *work, uint8_t *plain,
                                 size_t *pt_len_out, uint64_t *pn_out,
                                 size_t *hdr_len_out) {
    uint64_t largest = hs->have_rx_pn[2] ? hs->largest_rx_pn[2] : UINT64_MAX;
    size_t pt_len = 0, hlen = 0;
    uint64_t pn = 0;
    int phase;
    if (!hs || !hs->app_keys_ready) return 0;
    memcpy(work, pkt, pkt_len);
    if (quic_packet_unprotect(&hs->read_keys[MF_QUIC_ENC_APPDATA], 0,
                              largest, work, pkt_len, pn_offset, plain,
                              pkt_len, &pt_len, &pn, &hlen) == 0) {
        phase = (work[0] >> 2) & 1;
        if (phase == hs->app_phase) {
            *pt_len_out = pt_len; *pn_out = pn; *hdr_len_out = hlen;
            return 1;
        }
    }
    quic_hs_prepare_next_read(hs);
    if (hs->app_have_next_read) {
        memcpy(work, pkt, pkt_len);
        if (quic_packet_unprotect(&hs->app_next_read_keys, 0, largest,
                                  work, pkt_len, pn_offset, plain, pkt_len,
                                  &pt_len, &pn, &hlen) == 0) {
            phase = (work[0] >> 2) & 1;
            if (phase != hs->app_phase &&
                quic_hs_advance_app_keys(hs) == 0) {
                *pt_len_out = pt_len; *pn_out = pn; *hdr_len_out = hlen;
                return 1;
            }
        }
    }
    if (hs->app_have_prev_read) {
        memcpy(work, pkt, pkt_len);
        if (quic_packet_unprotect(&hs->app_prev_read_keys, 0, largest,
                                  work, pkt_len, pn_offset, plain, pkt_len,
                                  &pt_len, &pn, &hlen) == 0) {
            phase = (work[0] >> 2) & 1;
            if (phase == hs->app_prev_phase) {
                *pt_len_out = pt_len; *pn_out = pn; *hdr_len_out = hlen;
                return 1;
            }
        }
    }
    return 0;
}

static void quic_hs_send_crypto(void *arg, int level, const unsigned char *data,
                                size_t len) {
    QuicHs *hs = (QuicHs *)arg;
    if (!hs || level < 0 || level > 3 || !len) return;
    if (buffer_append(&hs->tx[level], data, len) != 0) hs->failed = 1;
}

static void quic_hs_yield_secret(void *arg, int level, int direction, int aead,
                                 int hash, const unsigned char *secret,
                                 size_t len) {
    QuicHs *hs = (QuicHs *)arg;
    QuicPacketKeys k;
    if (!hs || level < 0 || level > 3 || (direction != 0 && direction != 1))
        return;
    if (quic_derive_packet_keys(hash, aead, secret, len, &k) != 0) {
        hs->failed = 1;
        return;
    }
    if (direction == 0) {
        hs->read_keys[level] = k;
        hs->have_read[level] = 1;
        if (level == MF_QUIC_ENC_APPDATA) hs->have_app_read = 1;
    } else {
        hs->write_keys[level] = k;
        hs->have_write[level] = 1;
    }
    if (level == MF_QUIC_ENC_APPDATA &&
        (hash == QUIC_HASH_SHA256 || hash == QUIC_HASH_SHA384) &&
        secret && len <= sizeof(hs->app_read_secret)) {
        if (direction == 0) {
            memcpy(hs->app_read_secret, secret, len);
            hs->app_read_secret_len = len;
            hs->app_read_hash = hash;
            hs->app_read_aead = aead;
        } else {
            memcpy(hs->app_write_secret, secret, len);
            hs->app_write_secret_len = len;
            hs->app_write_hash = hash;
            hs->app_write_aead = aead;
        }
        if (hs->app_read_secret_len && hs->app_write_secret_len &&
            !hs->app_keys_ready) {
            hs->app_keys_ready = 1;
            hs->app_phase = 0;
            hs->app_have_prev_read = 0;
            hs->app_have_next_read = 0;
            hs->write_phase_acked = 1;
            hs->app_tx_packets = 0;
            quic_hs_prepare_next_read(hs);
        }
    }
}

static void quic_hs_got_tp(void *arg, const unsigned char *params, size_t len) {
    QuicHs *hs = (QuicHs *)arg;
    QuicTransportParams tp;
    if (hs && quic_transport_params_decode(params, len, &tp) == 0) {
        size_t i;
        hs->peer_tp = tp;
        hs->peer_tp_ok = 1;
        hs->tx_max_data = tp.initial_max_data;
        if (hs->h3ctx.c) {
            uint64_t lim = tp.active_connection_id_limit;
            if (lim < 2) lim = 2;
            if (lim > MF_QUIC_MAX_ISSUED_CIDS)
                lim = MF_QUIC_MAX_ISSUED_CIDS;
            hs->h3ctx.c->cid_limit = lim;
        }
        for (i = 0; i < sizeof(hs->tx_streams) / sizeof(hs->tx_streams[0]); i++) {
            if (hs->tx_streams[i].used) {
                uint64_t m = (hs->tx_streams[i].id & 3u) == 0
                    ? tp.initial_max_stream_data_bidi_local
                    : ((hs->tx_streams[i].id & 3u) == 1
                       ? tp.initial_max_stream_data_bidi_remote
                       : tp.initial_max_stream_data_uni);
                if (m > hs->tx_streams[i].max) hs->tx_streams[i].max = m;
            }
        }
    }
}

static void quic_hs_alert(void *arg, int code) {
    QuicHs *hs = (QuicHs *)arg;
    (void)code;
    if (hs) hs->failed = 1;
}

static void quic_init_to_packet_keys(const QuicInitialCrypto *ic,
                                     QuicPacketKeys *out) {
    memset(out, 0, sizeof(*out));
    out->aead = QUIC_AEAD_AES128GCM;
    out->hp = QUIC_HP_AES;
    out->key_len = 16;
    out->hp_key_len = 16;
    memcpy(out->key, ic->key, 16);
    memcpy(out->iv, ic->iv, 12);
    memcpy(out->hp_key, ic->hp, 16);
}

static int quic_build_local_tp(const QuicUdpConn *c, uint8_t *out, size_t cap,
                               size_t *out_len) {
    QuicTransportParams tp;
    quic_transport_params_defaults(&tp);
    if (c->odcid_len > 0 && c->odcid_len <= 20) {
        tp.has_original_dcid = 1;
        memcpy(tp.original_dcid, c->odcid, c->odcid_len);
        tp.original_dcid_len = c->odcid_len;
    }
    tp.has_initial_scid = 1;
    memcpy(tp.initial_scid, c->scid, c->scid_len);
    tp.initial_scid_len = c->scid_len;
    tp.has_retry_scid = 1;
    memcpy(tp.retry_scid, c->scid, c->scid_len);
    tp.retry_scid_len = c->scid_len;
    tp.has_stateless_reset_token = 1;
    quic_stateless_reset_token(tp.stateless_reset_token, c->scid,
                               c->scid_len);
    tp.max_idle_timeout = c->idle_ms;
    tp.initial_max_data = 1024u * 1024u;
    tp.initial_max_stream_data_bidi_local = 256u * 1024u;
    tp.initial_max_stream_data_bidi_remote = 256u * 1024u;
    tp.initial_max_stream_data_uni = 256u * 1024u;
    tp.initial_max_streams_bidi = 64;
    tp.initial_max_streams_uni = 64;
    tp.max_datagram_frame_size = 65535;
    tp.reset_stream_at = 1;
    tp.disable_active_migration = 1;
    tp.active_connection_id_limit = 4;
    return quic_transport_params_encode(&tp, out, cap, out_len);
}

/* ---------- HTTP/3 server callbacks ---------- */

static QuicTxStream *quic_tx_stream_find(QuicHs *hs, uint64_t id) {
    size_t i;
    if (!hs) return NULL;
    if (hs->tx_stream_cache && hs->tx_stream_cache->used &&
        hs->tx_stream_cache->id == id)
        return hs->tx_stream_cache;
    for (i = 0; i < sizeof(hs->tx_streams) / sizeof(hs->tx_streams[0]); i++) {
        if (hs->tx_streams[i].used && hs->tx_streams[i].id == id) {
            hs->tx_stream_cache = &hs->tx_streams[i];
            return &hs->tx_streams[i];
        }
    }
    return NULL;
}

static uint64_t quic_peer_stream_max(const QuicHs *hs, uint64_t stream_id) {
    if (!hs || !hs->peer_tp_ok) return 0;
    switch (stream_id & 3u) {
    case 0: return hs->peer_tp.initial_max_stream_data_bidi_local;
    case 1: return hs->peer_tp.initial_max_stream_data_bidi_remote;
    case 3: return hs->peer_tp.initial_max_stream_data_uni;
    default: return 0;
    }
}

static QuicTxStream *quic_tx_stream_get(QuicHs *hs, uint64_t id) {
    size_t i, victim = SIZE_MAX;
    QuicTxStream *e = quic_tx_stream_find(hs, id);
    if (e) return e;
    for (i = 0; i < sizeof(hs->tx_streams) / sizeof(hs->tx_streams[0]); i++) {
        if (!hs->tx_streams[i].used) { victim = i; break; }
    }
    if (victim == SIZE_MAX) {
        /* Only reclaim streams whose queued bytes were sent and FIN queued:
         * an open tunnel (e.g. WebTransport CONNECT) can send again later. */
        for (i = 0; i < sizeof(hs->tx_streams) / sizeof(hs->tx_streams[0]); i++) {
            if (hs->tx_streams[i].fin_queued &&
                hs->tx_streams[i].sent >= hs->tx_streams[i].off) {
                victim = i;
                break;
            }
        }
    }
    if (victim == SIZE_MAX) return NULL;
    e = &hs->tx_streams[victim];
    memset(e, 0, sizeof(*e));
    e->used = 1;
    e->id = id;
    e->max = quic_peer_stream_max(hs, id);
    hs->tx_stream_cache = e;
    return e;
}

static uint64_t quic_tx_offset_take(QuicHs *hs, uint64_t stream_id,
                                    size_t len, int fin) {
    QuicTxStream *e = quic_tx_stream_get(hs, stream_id);
    uint64_t off;
    if (!e || e->cancelled) return UINT64_MAX;
    off = e->off;
    if (off > UINT64_MAX - len) return UINT64_MAX;
    e->off += len;
    if (fin) e->fin_queued = 1;
    return off;
}

static int quic_h3_send_datagram_cb(void *arg, const uint8_t *data,
                                    size_t len) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    QuicDgramItem *it;
    size_t need;
    if (!hs || hs->failed || hs->h3_error || (!data && len)) return -1;
    if (!hs->peer_tp_ok || hs->peer_tp.max_datagram_frame_size == 0)
        return -1;
    need = 1 + quic_varint_len(len) + len;
    if (need > hs->peer_tp.max_datagram_frame_size) return -1;
    if (len > 1000 || len > 65536 - hs->dg_bytes) return -1;
    it = quic_dg_item_alloc();
    if (!it) return -1;
    it->data = malloc(len ? len : 1);
    if (!it->data) { quic_dg_item_free(it); return -1; }
    if (len) memcpy(it->data, data, len);
    it->len = len;
    if (hs->dg_tail) hs->dg_tail->next = it;
    else hs->dg_head = it;
    hs->dg_tail = it;
    hs->dg_bytes += len;
    return 0;
}

static void quic_h3_wt_stream_cb(void *arg, uint64_t session_id,
                                 uint64_t stream_id, int is_uni,
                                 const uint8_t *data, size_t len, int fin) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    H3Conn *h3 = hs ? hs->h3 : NULL;
    if (!h3 || hs->failed || hs->h3_error) return;
    if (data && len && !is_uni) {
        /* Built-in WebTransport demo hooks for exercising server-initiated
         * streams over the wire (hello payload after the marker). */
        if (len >= 9 && memcmp(data, "open-uni:", 9) == 0) {
            uint64_t nid = h3_conn_wt_open_stream(h3, session_id, 1);
            if (nid)
                (void)h3_conn_wt_send_stream(h3, nid, data + 9, len - 9, 1);
            (void)h3_conn_wt_send_stream(h3, stream_id, NULL, 0, 1);
            return;
        }
        if (len >= 10 && memcmp(data, "open-bidi:", 10) == 0) {
            uint64_t nid = h3_conn_wt_open_stream(h3, session_id, 0);
            if (nid)
                (void)h3_conn_wt_send_stream(h3, nid, data + 10,
                                             len - 10, 0);
            (void)h3_conn_wt_send_stream(h3, stream_id, NULL, 0, 1);
            return;
        }
        if (h3_conn_wt_send_stream(h3, stream_id, data, len, 0) != 0)
            return;
    }
    if (fin)
        (void)h3_conn_wt_send_stream(h3, stream_id, NULL, 0, 1);
}

static void quic_h3_wt_datagram_cb(void *arg, uint64_t session_id,
                                   const uint8_t *data, size_t len) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    if (hs && hs->h3)
        h3_conn_wt_send_datagram(hs->h3, session_id, data, len);
}

static int quic_h3_send_stream(void *arg, uint64_t stream_id,
                               const uint8_t *data, size_t len, int fin) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    QuicTxItem *it;
    uint64_t off;
    if (!hs || hs->failed || hs->h3_error) return -1;
    if (len > 4u * 1024u * 1024u ||
        hs->tx_bytes > 4u * 1024u * 1024u - len)
        return -1;
    it = quic_tx_item_alloc();
    if (!it) return -1;
    off = quic_tx_offset_take(hs, stream_id, len, fin);
    if (off == UINT64_MAX) { quic_tx_item_free(it); return -1; }
    if (len) {
        it->base = malloc(len);
        if (!it->base) { quic_tx_item_free(it); return -1; }
        memcpy(it->base, data, len);
        it->data = it->base;
    }
    it->stream_id = stream_id;
    it->offset = off;
    it->len = len;
    it->fin = fin;
    if (hs->tx_tail) hs->tx_tail->next = it;
    else hs->tx_head = it;
    hs->tx_tail = it;
    hs->tx_bytes += len;
    return 0;
}

static int quic_h3_host_of(const char *auth, size_t auth_len,
                           char *host, size_t cap, Slice *out) {
    const char *p = auth;
    size_t n = auth_len, i;
    if (!p || n == 0) return 0;
    if (p[0] == '[') {
        const char *e = memchr(p, ']', n);
        if (e) { p++; n = (size_t)(e - p); }
    } else {
        const char *c = memchr(p, ':', n);
        if (c) n = (size_t)(c - p);
    }
    if (n >= cap) n = cap - 1;
    for (i = 0; i < n; i++) {
        char ch = p[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        host[i] = ch;
    }
    host[n] = 0;
    if (out) { out->p = host; out->n = n; }
    return 1;
}

static const Site *quic_h3_pick_site(const QuicListener *ql,
                                     const char *auth, size_t auth_len,
                                     const char *host, size_t host_len) {
    size_t i;
    const Site *def = NULL;
    for (i = 0; i < cfg.site_count && i < MF_MAX_SITES; i++) {
        const Site *site;
        unsigned k;
        if (!(ql->site_mask & ((uint64_t)1 << i))) continue;
        site = &cfg.sites[i];
        for (k = 0; k < site->name_count && k < MF_MAX_NAMES; k++) {
            const SiteName *nm = &site->names[k];
            size_t nl = strlen(nm->name);
            if (nm->is_default && !def) def = site;
            if (!nl) continue;
            if (nm->is_wildcard) {
                if (nl > 2 && host_len > nl - 2 &&
                    memcmp(host + host_len - (nl - 2), nm->name + 2,
                           nl - 2) == 0)
                    return site;
            } else if (nl == host_len && memcmp(host, nm->name, host_len) == 0) {
                return site;
            }
        }
    }
    if (def) return def;
    (void)auth; (void)auth_len;
    return &cfg.sites[ql->first_site];
}

static int quic_cc_no_cache(Slice v) {
    char buf[128];
    size_t i, n = v.n < sizeof(buf) - 1 ? v.n : sizeof(buf) - 1;
    if (!v.p) return 0;
    for (i = 0; i < n; i++) {
        char ch = v.p[i];
        if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
        buf[i] = ch;
    }
    buf[n] = 0;
    return strstr(buf, "no-cache") || strstr(buf, "no-store") ||
           strstr(buf, "max-age=0");
}


/* ---------- HTTP/3 async backend dispatch (proxy/FastCGI/WebSocket) ---------- */

#define QUIC_H3_BUF_MAX    (64u * 1024u)
#define QUIC_H3_TX_HIGH    (192u * 1024u)

static void quic_hs_flush(int li, QuicUdpConn *c, QuicHs *hs);
static void quic_h3_send_close(int li, QuicUdpConn *c, QuicHs *hs,
                               uint64_t code);

static void quic_h3_req_ep_update(QuicH3Req *r);
static void quic_h3_hs_flush_owned(QuicHs *hs);

static QuicH3Req *quic_h3_req_find(QuicHs *hs, uint64_t stream_id) {
    QuicH3Req *r;
    if (!hs) return NULL;
    for (r = hs->h3_reqs; r; r = r->next)
        if (r->stream_id == stream_id) return r;
    return NULL;
}

static void quic_h3_req_destroy(QuicH3Req *r) {
    if (!r) return;
    if (r->ep_done && r->fd >= 0) epoll_ctl(ep_fd, EPOLL_CTL_DEL, r->fd, NULL);
    r->ep_done = 0;
    if (r->backend) {
        backend_destroy(r->backend);
        r->backend = NULL;
        r->rc.backend = NULL;
    }
    if (r->ws) {
        ws_destroy(r->ws);
        r->ws = NULL;
    }
    buffer_free(&r->rc.in);
    buffer_free(&r->rc.out);
    buffer_free(&r->rc.early);
    buffer_free(&r->rc.gw_req_headers);
    buffer_free(&r->head);
    buffer_free(&r->outbuf);
    buffer_free(&r->inbuf);
    free(r->req_arena);
    free(r);
}

static void quic_h3_req_unlink_free(QuicH3Req *r) {
    QuicHs *hs;
    QuicH3Req **pp;
    int found = 0;
    if (!r || r->freeing) return;
    r->freeing = 1;
    hs = r->hs;
    if (!hs) return;
    pp = &hs->h3_reqs;
    while (*pp) {
        if (*pp == r) {
            *pp = r->next;
            found = 1;
            break;
        }
        pp = &(*pp)->next;
    }
    if (!found) return;
    r->hs = NULL;
    quic_h3_req_destroy(r);
}

static void quic_h3_req_free_all(QuicHs *hs) {
    QuicH3Req *r;
    if (!hs) return;
    r = hs->h3_reqs;
    hs->h3_reqs = NULL;
    while (r) {
        QuicH3Req *next = r->next;
        r->next = NULL;
        r->freeing = 1;
        r->hs = NULL;
        quic_h3_req_destroy(r);
        r = next;
    }
}

static void quic_h3_req_ep_update(QuicH3Req *r) {
    struct epoll_event ev;
    uint32_t events = EPOLLERR | EPOLLHUP;
    if (!r || r->freeing || r->fd < 0) return;
    if (r->kind == 1) {
        int w;
        if (!r->ws) return;
        w = ws_want_backend(r->ws);
        if (w & WS_EV_READ) events |= EPOLLIN;
        if (w & WS_EV_WRITE) events |= EPOLLOUT;
    } else {
        int w;
        if (!r->backend) return;
        w = backend_want(r->backend);
        if (w & BEV_READ) events |= EPOLLIN;
        if (w & BEV_WRITE) events |= EPOLLOUT;
    }
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = (void *)((uintptr_t)r | 5u); /* tag low bits = 5 */
    if (epoll_ctl(ep_fd, r->ep_done ? EPOLL_CTL_MOD : EPOLL_CTL_ADD,
                  r->fd, &ev) != 0) {
        if (!r->ep_done) {
            r->fd = -1;
        }
    } else {
        r->ep_done = 1;
    }
}

/* Parse an HTTP/1.x status line + header block. Returns 1 on success,
 * 0 when the head is incomplete, -1 on malformed input. */
static int quic_h3_parse_head(const char *raw, size_t rawlen, size_t *head_len,
                              int *status_out, HHeader **hdrs_out,
                              size_t *count_out) {
    ptrdiff_t he;
    HHeader *hdrs;
    size_t cnt = 0, pos;
    const char *nl, *sp;
    int st = 0, digits = 0;

    if (!raw || !status_out || !hdrs_out || !count_out) return -1;
    he = mf_header_end_c(raw, rawlen);
    if (he < 0) return 0;
    if (he < 12 || memcmp(raw, "HTTP/1.", 7) != 0) return -1;
    nl = memchr(raw, '\n', (size_t)he);
    if (!nl) return -1;
    sp = memchr(raw, ' ', (size_t)(nl - raw));
    if (!sp || sp + 4 > nl) return -1;
    for (pos = 1; pos <= 3; pos++) {
        if (sp[pos] < '0' || sp[pos] > '9') return -1;
        st = st * 10 + (sp[pos] - '0');
        digits++;
    }
    if (digits != 3 || st < 100 || st > 599) return -1;

    hdrs = calloc(64, sizeof(*hdrs));
    if (!hdrs) return -1;
    pos = (size_t)(nl - raw) + 1;
    while (pos + 2 <= (size_t)he) {
        const char *line = raw + pos;
        const char *eol = memchr(line, '\n', (size_t)he - pos);
        size_t llen, nlen, vlen, k;
        const char *colon, *v, *ve;
        char *nm;
        if (!eol) break;
        llen = (size_t)(eol - line);
        if (llen && line[llen - 1] == '\r') llen--;
        pos = (size_t)(eol - raw) + 1;
        if (llen == 0) break;
        colon = memchr(line, ':', llen);
        if (!colon) goto bad;
        nlen = (size_t)(colon - line);
        if (nlen == 0) goto bad;
        {
            Slice hn = { line, nlen };
            if (slice_ieq(hn, "connection") ||
                slice_ieq(hn, "keep-alive") ||
                slice_ieq(hn, "proxy-connection") ||
                slice_ieq(hn, "transfer-encoding") ||
                slice_ieq(hn, "upgrade"))
                continue;
        }
        v = colon + 1;
        ve = line + llen;
        while (v < ve && (*v == ' ' || *v == '\t')) v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        vlen = (size_t)(ve - v);
        if (cnt >= 64) goto bad;
        nm = malloc(nlen + 1);
        if (!nm) goto bad;
        for (k = 0; k < nlen; k++) {
            char ch = line[k];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            nm[k] = ch;
        }
        nm[nlen] = 0;
        hdrs[cnt].name = nm;
        hdrs[cnt].name_len = nlen;
        hdrs[cnt].value = malloc(vlen + 1);
        if (!hdrs[cnt].value) {
            free(nm);
            goto bad;
        }
        if (vlen) memcpy(hdrs[cnt].value, v, vlen);
        hdrs[cnt].value[vlen] = 0;
        hdrs[cnt].value_len = vlen;
        cnt++;
    }
    *head_len = (size_t)he;
    *status_out = st;
    *hdrs_out = hdrs;
    *count_out = cnt;
    return 1;
bad:
    if (cnt) hpack_headers_free(hdrs, cnt);
    free(hdrs);
    return -1;
}

static size_t quic_h3_out_room(QuicH3Req *r) {
    size_t used = r->outbuf.len - r->outbuf_off;
    if (r->outbuf_off && (r->outbuf_off >= 16384 || used == 0)) {
        if (used)
            memmove(r->outbuf.data, r->outbuf.data + r->outbuf_off, used);
        r->outbuf.len = used;
        r->outbuf_off = 0;
        if (used == 0 && r->outbuf.data) r->outbuf.data[0] = 0;
    }
    return used < QUIC_H3_BUF_MAX ? QUIC_H3_BUF_MAX - used : 0;
}

static void quic_h3_req_drain(QuicH3Req *r) {
    QuicHs *hs;
    if (!r || r->freeing) return;
    hs = r->hs;
    if (!hs || hs->failed || hs->h3_error || !hs->h3) return;
    while (r->outbuf_off < r->outbuf.len &&
           hs->tx_bytes < QUIC_H3_TX_HIGH) {
        size_t avail = r->outbuf.len - r->outbuf_off;
        size_t chunk = avail > 16384 ? 16384 : avail;
        uint64_t rc = h3_conn_send_data(hs->h3, r->stream_id,
                                        (const uint8_t *)r->outbuf.data +
                                            r->outbuf_off,
                                        chunk, 0);
        if (rc) {
            hs->h3_error = rc;
            return;
        }
        r->outbuf_off += chunk;
    }
    if (r->outbuf_off >= r->outbuf.len) {
        r->outbuf.len = 0;
        r->outbuf_off = 0;
        if (r->outbuf.data) r->outbuf.data[0] = 0;
    } else if (r->outbuf_off >= 16384) {
        size_t left = r->outbuf.len - r->outbuf_off;
        memmove(r->outbuf.data, r->outbuf.data + r->outbuf_off, left);
        r->outbuf.len = left;
        r->outbuf_off = 0;
    }
}

/* Queue bytes from a streaming proxy/FastCGI response head/body, or from a
 * WebSocket tunnel, into the H3 DATA stream with bounded backpressure. */
static ssize_t quic_h3_sink_write(void *ctx, const void *data, size_t len) {
    QuicH3Req *r = (QuicH3Req *)ctx;
    const uint8_t *p = (const uint8_t *)data;
    size_t accepted = 0;

    if (!r || r->freeing) return -1;
    if (!data && len) return -1;
    if (len == 0) return 0;
    if (r->kind == 1) {
        size_t room = quic_h3_out_room(r);
        size_t take = len < room ? len : room;
        if (take && buffer_append(&r->outbuf, p, take)) return -1;
        if (take) quic_h3_req_drain(r);
        return (ssize_t)take;
    }
    if (!r->head_parsed) {
        size_t prev = r->head.len;
        ptrdiff_t he;
        if (r->head.len + len > 65536 + 4) return -1;
        if (buffer_append(&r->head, p, len)) return -1;
        he = mf_header_end_c(r->head.data, r->head.len);
        if (he < 0) return (ssize_t)len;
        {
            size_t hlen = (size_t)he, tail, room, take;
            int status = 0;
            HHeader *hdrs = NULL;
            size_t cnt = 0;
            if (quic_h3_parse_head(r->head.data, hlen, &hlen, &status, &hdrs,
                                   &cnt) != 1)
                return -1;
            {
                uint64_t rc = h3_conn_respond_headers(r->hs->h3, r->stream_id,
                                                      status, hdrs, cnt);
                hpack_headers_free(hdrs, cnt);
                free(hdrs);
                if (rc) {
                    r->hs->h3_error = rc;
                    return -1;
                }
            }
            r->head_parsed = 1;
            r->streaming = 1;
            accepted = hlen > prev ? hlen - prev : 0;
            tail = r->head.len - hlen;
            room = quic_h3_out_room(r);
            take = tail < room ? tail : room;
            if (take && buffer_append(&r->outbuf,
                                      (const uint8_t *)r->head.data + hlen,
                                      take))
                return -1;
            accepted += take;
            r->head.len = 0;
            if (r->head.data) r->head.data[0] = 0;
            if (take) quic_h3_req_drain(r);
            return (ssize_t)accepted;
        }
    }
    {
        size_t room = quic_h3_out_room(r);
        size_t take = len < room ? len : room;
        if (take && buffer_append(&r->outbuf, p, take)) return -1;
        if (take) quic_h3_req_drain(r);
        accepted = take;
    }
    return (ssize_t)accepted;
}

static ssize_t quic_h3_sink_read(void *ctx, void *buf, size_t cap) {
    QuicH3Req *r = (QuicH3Req *)ctx;
    size_t avail, n;
    if (!r || r->freeing || !buf) return -1;
    if (!cap) return 0;
    avail = r->inbuf.len - r->inbuf_off;
    if (avail) {
        n = avail < cap ? avail : cap;
        memcpy(buf, r->inbuf.data + r->inbuf_off, n);
        r->inbuf_off += n;
        if (r->inbuf_off >= r->inbuf.len) {
            r->inbuf.len = 0;
            r->inbuf_off = 0;
            if (r->inbuf.data) r->inbuf.data[0] = 0;
        } else if (r->inbuf_off >= 16384) {
            size_t left = r->inbuf.len - r->inbuf_off;
            memmove(r->inbuf.data, r->inbuf.data + r->inbuf_off, left);
            r->inbuf.len = left;
            r->inbuf_off = 0;
        }
        return (ssize_t)n;
    }
    if (r->in_eof) return 0;
    return -2;
}

/* Parse an HTTP/1-style trailer line block into owned lower-cased HHeader
 * fields for HTTP/3 response trailers. Hop-by-hop and framing fields are
 * skipped. Returns 0 on success (possibly zero fields), -1 on OOM. */
static int h1_trailers_parse(const Buffer *raw, HHeader **out, size_t *out_n) {
    HHeader *arr;
    size_t n = 0, pos = 0;
    if (out) *out = NULL;
    if (out_n) *out_n = 0;
    if (!raw || !raw->len) return 0;
    arr = calloc(64, sizeof(*arr));
    if (!arr) return -1;
    while (pos < raw->len && n < 64) {
        const char *line = raw->data + pos;
        const char *nl = memchr(line, '\n', raw->len - pos);
        size_t llen, nlen, vlen, k;
        const char *colon, *v, *ve;
        char *nm, *val;
        if (!nl) break;
        llen = (size_t)(nl - line);
        pos += llen + 1;
        if (llen && line[llen - 1] == '\r') llen--;
        if (!llen) continue;
        colon = memchr(line, ':', llen);
        if (!colon || colon == line) continue;
        nlen = (size_t)(colon - line);
        if (nlen == 0 || nlen >= 256) continue;
        for (k = 0; k < nlen; k++) {
            unsigned char ch = (unsigned char)line[k];
            if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch + 32);
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
                  strchr("!#$%&'*+-.^_`|~", (int)ch)))
                break;
        }
        if (k != nlen) continue;
        {
            char tmp[256];
            Slice nm_s;
            memcpy(tmp, line, nlen);
            for (k = 0; k < nlen; k++)
                if (tmp[k] >= 'A' && tmp[k] <= 'Z')
                    tmp[k] = (char)(tmp[k] + 32);
            nm_s.p = tmp;
            nm_s.n = nlen;
            if (tmp[0] == ':' || header_name_skipped_h2(nm_s) ||
                slice_ieq(nm_s, "content-length") || slice_ieq(nm_s, "host"))
                continue;
        }
        v = colon + 1;
        ve = line + llen;
        while (v < ve && (*v == ' ' || *v == '\t')) v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
        vlen = (size_t)(ve - v);
        nm = malloc(nlen + 1);
        val = malloc(vlen + 1);
        if (!nm || !val) { free(nm); free(val); goto fail; }
        for (k = 0; k < nlen; k++) {
            char ch = line[k];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            nm[k] = ch;
        }
        nm[nlen] = 0;
        if (vlen) memcpy(val, v, vlen);
        val[vlen] = 0;
        arr[n].name = nm;
        arr[n].name_len = nlen;
        arr[n].value = val;
        arr[n].value_len = vlen;
        n++;
    }
    if (out) *out = arr;
    if (out_n) *out_n = n;
    return 0;
fail:
    if (n) hpack_headers_free(arr, n);
    free(arr);
    return -1;
}

static void quic_h3_req_finish_stream(QuicH3Req *r) {
    QuicHs *hs;
    if (!r || r->freeing) return;
    hs = r->hs;
    if (!r->stream_fin_sent) {
        r->stream_fin_sent = 1;
        if (hs && hs->h3 && !hs->h3_error) {
            const Buffer *tr = (r->kind == 0 && r->backend && r->head_parsed)
                                   ? backend_resp_trailers(r->backend)
                                   : NULL;
            HHeader *th = NULL;
            size_t tn = 0;
            uint64_t rc;
            if (tr && tr->len &&
                h1_trailers_parse(tr, &th, &tn) == 0 && tn > 0) {
                rc = h3_conn_send_trailers(hs->h3, r->stream_id, th, tn, 1);
            } else {
                rc = h3_conn_send_data(hs->h3, r->stream_id, NULL, 0, 1);
            }
            if (th) {
                hpack_headers_free(th, tn);
                free(th);
            }
            if (rc) hs->h3_error = rc;
        }
    }
    quic_h3_req_unlink_free(r);
}

static void quic_h3_req_send_error(QuicH3Req *r, int status) {
    QuicHs *hs;
    const char *text;
    char body[160];
    char cl[24];
    char date[40];
    char alt[80];
    HHeader hdrs[4];
    size_t nh = 0, blen;

    if (!r || r->freeing) return;
    hs = r->hs;
    if (!hs || !hs->h3) {
        quic_h3_req_unlink_free(r);
        return;
    }
    if (status < 400 || status > 599) status = 502;
    text = status_text(status);
    blen = strlen(text);
    if (blen >= sizeof(body)) blen = sizeof(body) - 1;
    memcpy(body, text, blen);
    body[blen] = 0;
    memset(hdrs, 0, sizeof(hdrs));
    hdrs[0].name = (char *)"content-type";
    hdrs[0].name_len = 12;
    hdrs[0].value = (char *)"text/plain; charset=utf-8";
    hdrs[0].value_len = 25;
    snprintf(cl, sizeof(cl), "%zu", blen);
    hdrs[1].name = (char *)"content-length";
    hdrs[1].name_len = 14;
    hdrs[1].value = cl;
    hdrs[1].value_len = strlen(cl);
    snprintf(date, sizeof(date), "%s", http_date_now());
    hdrs[2].name = (char *)"date";
    hdrs[2].name_len = 4;
    hdrs[2].value = date;
    hdrs[2].value_len = strlen(date);
    nh = 3;
    if (r->site && r->site->quic_listen_count) {
        snprintf(alt, sizeof(alt), "h3=\":%u\"; ma=86400",
                 (unsigned)r->site->quic_listen[0].port);
        hdrs[3].name = (char *)"alt-svc";
        hdrs[3].name_len = 7;
        hdrs[3].value = alt;
        hdrs[3].value_len = strlen(alt);
        nh = 4;
    }
    if (r->kind == 1 || r->head_parsed || r->streaming) {
        uint64_t rc = h3_conn_send_data(hs->h3, r->stream_id, NULL, 0, 1);
        if (rc) hs->h3_error = rc;
    } else {
        uint64_t rc = h3_conn_respond(hs->h3, r->stream_id, status, hdrs, nh,
                                      (const uint8_t *)body, blen, 1);
        if (rc) hs->h3_error = rc;
    }
    quic_h3_req_unlink_free(r);
}

static void quic_h3_req_finish_buffered(QuicH3Req *r) {
    QuicHs *hs;
    const Buffer *resp;
    int status;
    size_t hlen = 0, cnt = 0, blen = 0;
    HHeader *hdrs = NULL;
    int st = 0;

    if (!r || r->freeing) return;
    hs = r->hs;
    if (!hs || !hs->h3) {
        quic_h3_req_unlink_free(r);
        return;
    }
    resp = r->backend ? backend_response(r->backend) : NULL;
    status = r->backend ? backend_status(r->backend) : 502;
    if (!resp) {
        quic_h3_req_send_error(r, status ? status : 502);
        return;
    }
    buffer_clear(&r->rc.out);
    if (buffer_append(&r->rc.out, resp->data ? resp->data : "", resp->len)) {
        quic_h3_req_send_error(r, 500);
        return;
    }
    r->rc.site = r->site;
    r->rc.gw_resp_filtered = 0;
    maybe_gzip_upstream_response(&r->rc);
    gateway_filter_response(&r->rc);
    if (quic_h3_parse_head(r->rc.out.data ? r->rc.out.data : "",
                           r->rc.out.len, &hlen, &st, &hdrs, &cnt) != 1) {
        quic_h3_req_send_error(r, 502);
        return;
    }
    blen = r->rc.out.len - hlen;
    {
        const Buffer *tr = backend_resp_trailers(r->backend);
        HHeader *th = NULL;
        size_t tn = 0;
        uint64_t rc;
        if (tr && tr->len &&
            h1_trailers_parse(tr, &th, &tn) == 0 && tn > 0) {
            rc = h3_conn_respond(hs->h3, r->stream_id, st, hdrs, cnt,
                                 (const uint8_t *)r->rc.out.data + hlen,
                                 blen, 0);
            if (!rc)
                rc = h3_conn_send_trailers(hs->h3, r->stream_id, th, tn, 1);
        } else {
            rc = h3_conn_respond(hs->h3, r->stream_id, st, hdrs, cnt,
                                 (const uint8_t *)r->rc.out.data + hlen,
                                 blen, 1);
        }
        if (th) {
            hpack_headers_free(th, tn);
            free(th);
        }
        if (rc) hs->h3_error = rc;
    }
    hpack_headers_free(hdrs, cnt);
    free(hdrs);
    quic_h3_req_unlink_free(r);
}

static int quic_h3_reqs_pump(QuicHs *hs) {
    QuicH3Req *r;
    int progress = 0;
    if (!hs || hs->failed || hs->h3_error || !hs->h3) return 0;
    for (r = hs->h3_reqs; r; ) {
        QuicH3Req *next = r->next;
        if (r->freeing) { r = next; continue; }
        if (r->kind == 1 && r->ws) {
            if (!r->ws_done && ws_client_writable(r->ws) < 0)
                r->ws_done = 1;
            if (!r->ws_done) {
                if (ws_client_read(r->ws) < 0) r->ws_done = 1;
            }
            {
                size_t before = hs->tx_bytes;
                quic_h3_req_drain(r);
                if (hs->tx_bytes != before) progress = 1;
            }
            if (hs->h3_error) break;
            if (r->ws_done && r->outbuf_off >= r->outbuf.len) {
                progress = 1;
                quic_h3_req_finish_stream(r);
            } else if (!r->freeing) {
                quic_h3_req_ep_update(r);
            }
        } else if (r->kind == 0 && r->streaming && r->backend) {
            size_t before = hs->tx_bytes;
            quic_h3_req_drain(r);
            if (hs->tx_bytes != before) progress = 1;
            if (hs->h3_error) break;
            if (!r->freeing && !r->in_flush &&
                (r->outbuf.len - r->outbuf_off) < QUIC_H3_BUF_MAX / 2 &&
                backend_client_blocked(r->backend)) {
                int ev;
                r->in_flush = 1;
                ev = backend_event(r->backend, BEV_FLUSH);
                r->in_flush = 0;
                if (ev < 0) {
                    quic_h3_req_send_error(r, backend_status(r->backend));
                    r = next;
                    continue;
                }
                if (ev == BEV_RECONNECT) {
                    r->fd = backend_fd(r->backend);
                    r->ep_done = 0;
                    quic_h3_req_ep_update(r);
                    r = next;
                    continue;
                }
                before = hs->tx_bytes;
                quic_h3_req_drain(r);
                if (hs->tx_bytes != before) progress = 1;
                if (hs->h3_error) break;
            }
            if (!r->freeing && r->head_parsed &&
                backend_finished(r->backend) &&
                !backend_client_blocked(r->backend) &&
                r->outbuf_off >= r->outbuf.len) {
                progress = 1;
                quic_h3_req_finish_stream(r);
            } else if (!r->freeing) {
                quic_h3_req_ep_update(r);
            }
        }
        r = next;
    }
    return progress;
}

static void quic_h3_connect_data_cb(void *arg, uint64_t stream_id,
                                    const uint8_t *data, size_t len, int fin) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    QuicH3Req *r;
    if (!hs || hs->failed || hs->h3_error) return;
    r = quic_h3_req_find(hs, stream_id);
    if (!r || r->kind != 1 || r->freeing) return;
    if (len) {
        if (r->inbuf.len > 65536 - len &&
            r->inbuf.len - r->inbuf_off > 65536 - len) {
            r->ws_done = 1;
        } else if (buffer_append(&r->inbuf, data, len)) {
            r->ws_done = 1;
        }
    }
    if (fin) r->in_eof = 1;
    if (!r->ws_done && r->ws && ws_client_read(r->ws) < 0)
        r->ws_done = 1;
    quic_h3_req_drain(r);
    if (!r->freeing) quic_h3_req_ep_update(r);
}

static void quic_h3_stream_reset_cb(void *arg, uint64_t stream_id,
                                    uint64_t error_code) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    QuicHs *hs = ctx ? ctx->hs : NULL;
    QuicH3Req *r;
    (void)error_code;
    if (!hs) return;
    r = quic_h3_req_find(hs, stream_id);
    if (r) quic_h3_req_unlink_free(r);
}

static void quic_h3_req_event(QuicH3Req *r, uint32_t evts) {
    QuicHs *hs;
    if (!r || r->freeing) return;
    hs = r->hs;
    if (!hs || hs->failed || hs->h3_error) return;
    r->deadline = now_ms() +
                  (uint64_t)(r->site ? r->site->backend_timeout : 60u) * 1000u;
    if (r->kind == 1) {
        if (r->ws) {
            int wev = 0, rc;
            if (evts & (EPOLLIN | EPOLLHUP)) wev |= WS_EV_READ;
            if (evts & EPOLLOUT) wev |= WS_EV_WRITE;
            if (evts & EPOLLERR) wev |= WS_EV_ERROR;
            rc = ws_event(r->ws, wev);
            if (rc == 1) r->ws_done = 1;
            if (!r->ws_done && ws_client_writable(r->ws) < 0)
                r->ws_done = 1;
        }
        if (!r->freeing) quic_h3_req_ep_update(r);
        if (!hs->h3_error) quic_h3_reqs_pump(hs);
        quic_h3_hs_flush_owned(hs);
        return;
    }
    if (!r->backend) return;
    {
        int rc = 0;
        if (evts & EPOLLOUT) {
            rc = backend_event(r->backend, BEV_WRITE);
            if (rc == BEV_RECONNECT) {
                r->fd = backend_fd(r->backend);
                r->ep_done = 0;
                quic_h3_req_ep_update(r);
                quic_h3_hs_flush_owned(hs);
                return;
            }
            if (rc < 0) {
                quic_h3_req_send_error(r, backend_status(r->backend));
                quic_h3_hs_flush_owned(hs);
                return;
            }
            if (rc == 1) goto done;
        }
        if (evts & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
            rc = backend_event(r->backend, BEV_READ);
            if (rc == BEV_RECONNECT) {
                r->fd = backend_fd(r->backend);
                r->ep_done = 0;
                quic_h3_req_ep_update(r);
                quic_h3_hs_flush_owned(hs);
                return;
            }
            if (rc < 0) {
                quic_h3_req_send_error(r, backend_status(r->backend));
                quic_h3_hs_flush_owned(hs);
                return;
            }
            if (rc == 1) goto done;
        }
        if (!r->freeing) quic_h3_req_ep_update(r);
        if (!hs->h3_error) quic_h3_reqs_pump(hs);
        quic_h3_hs_flush_owned(hs);
        return;
done:
        if (backend_streams(r->backend)) {
            if (!hs->h3_error) quic_h3_reqs_pump(hs);
            quic_h3_hs_flush_owned(hs);
            return;
        }
        quic_h3_req_finish_buffered(r);
        quic_h3_hs_flush_owned(hs);
    }
}

static void quic_h3_reqs_tick(QuicHs *hs, uint64_t now) {
    QuicH3Req *r;
    if (!hs) return;
    for (r = hs->h3_reqs; r; ) {
        QuicH3Req *next = r->next;
        if (r->deadline && r->deadline <= now && !r->freeing) {
            if (r->kind == 1) {
                r->ws_done = 1;
                if (r->outbuf_off >= r->outbuf.len)
                    quic_h3_req_finish_stream(r);
                else
                    quic_h3_req_drain(r);
            } else if (r->streaming || r->head_parsed) {
                quic_h3_req_finish_stream(r);
            } else {
                quic_h3_req_send_error(r, 504);
            }
        }
        r = next;
    }
}

/* Stable copies of the request slices used by response transforms/logging
 * after the H3 stream frees its own header storage. */
static void quic_h3_req_freeze(QuicH3Req *r, const HttpRequest *src,
                               const char *path, const char *api_key_id,
                               const char *client, const char *req_id) {
    Slice *fields[17];
    size_t nf = 0, total = 0, i, off = 0;
    char *arena;

    r->rc.req = *src;
    fields[nf++] = &r->rc.req.method;
    fields[nf++] = &r->rc.req.target;
    fields[nf++] = &r->rc.req.host;
    fields[nf++] = &r->rc.req.if_none_match;
    fields[nf++] = &r->rc.req.content_type;
    fields[nf++] = &r->rc.req.if_match;
    fields[nf++] = &r->rc.req.if_modified_since;
    fields[nf++] = &r->rc.req.if_unmodified_since;
    fields[nf++] = &r->rc.req.if_range;
    fields[nf++] = &r->rc.req.range;
    fields[nf++] = &r->rc.req.accept_encoding;
    fields[nf++] = &r->rc.req.available_dictionary;
    fields[nf++] = &r->rc.req.dictionary_id;
    fields[nf++] = &r->rc.req.referer;
    fields[nf++] = &r->rc.req.user_agent;
    fields[nf++] = &r->rc.req.x_request_id;
    fields[nf++] = &r->rc.req.trailers;
    for (i = 0; i < nf; i++)
        if (fields[i]->p && fields[i]->n) total += fields[i]->n;
    arena = malloc(total ? total : 1);
    if (!arena) {
        for (i = 0; i < nf; i++) {
            fields[i]->p = NULL;
            fields[i]->n = 0;
        }
        r->rc.req.body = NULL;
        r->rc.req.body_len = 0;
        return;
    }
    for (i = 0; i < nf; i++) {
        Slice *sl = fields[i];
        if (sl->p && sl->n) {
            memcpy(arena + off, sl->p, sl->n);
            sl->p = arena + off;
            off += sl->n;
        } else {
            sl->p = NULL;
            sl->n = 0;
        }
    }
    r->req_arena = arena;
    r->rc.req.body = NULL;
    r->rc.req.body_len = 0;
    if (path) snprintf(r->rc.path, sizeof(r->rc.path), "%s", path);
    if (api_key_id)
        snprintf(r->rc.api_key_id, sizeof(r->rc.api_key_id), "%s",
                 api_key_id);
    if (client) snprintf(r->rc.client, sizeof(r->rc.client), "%s", client);
    if (req_id) snprintf(r->rc.req_id, sizeof(r->rc.req_id), "%s", req_id);
    else r->rc.req_id[0] = 0;
    r->rc.site = r->site;
    r->rc.cache = &caches[r->site - cfg.sites];
    r->rc.fake = 1;
    r->rc.ctl_slot = UINT32_MAX;
    r->rc.state = 1;
    r->rc.gw_resp_filtered = 0;
}

static int quic_h3_serve_bridge(void *arg, const H3Request *req,
                                H3Response *resp) {
    QuicH3Ctx *ctx = (QuicH3Ctx *)arg;
    const QuicListener *ql = &quic_listeners[ctx->li];
    char hostbuf[MF_NAME_LEN];
    Slice host = { NULL, 0 };
    int has_host = quic_h3_host_of(req->authority, req->authority_len,
                                    hostbuf, sizeof(hostbuf), &host);
    const Site *site = quic_h3_pick_site(ql, req->authority, req->authority_len,
                                          hostbuf, has_host ? host.n : 0);
    Conn fc;
    size_t i, rawlen, hdrlen = 0, clen = 0, pos;
    char *raw, *hdr_end = NULL;
    unsigned char *body = NULL;
    size_t body_len = 0;
    int stream_fd = -1;
    uint64_t stream_off = 0, stream_len = 0;
    Slice query = { NULL, 0 };
    int status = 0, r;

    memset(resp, 0, sizeof(*resp));
    resp->body_fd = -1;
    if (site->strict_host && has_host && site_rejects_host(site, host)) {
        resp->status = 421;
        return 0;
    }
    if (req->body_len > site->max_body) {
        resp->status = 413;
        return 0;
    }
    if (req->is_connect) {
        if (req->protocol && req->protocol_len == 15 &&
            memcmp(req->protocol, "webtransport-h3", 15) == 0) {
            resp->status = 200;
            return 0;
        }
        if (!(req->protocol && req->protocol_len == 9 &&
              memcmp(req->protocol, "websocket", 9) == 0)) {
            resp->status = 501;
            return 0;
        }
    }
    memset(&fc, 0, sizeof(fc));
    fc.closing = 1;
    fc.fake = 1;                /* conn_update()/dl_clear() become no-ops */
    fc.ctl_slot = UINT32_MAX;
    fc.site = site;
    fc.cache = &caches[site - cfg.sites];
    if (ctx->c) addr_to_str(&ctx->c->peer, fc.client, sizeof(fc.client));
    else snprintf(fc.client, sizeof(fc.client), "%s", "quic");
    fc.req.method.p = req->method; fc.req.method.n = req->method_len;
    fc.req.target.p = req->path; fc.req.target.n = req->path_len;
    fc.req.host.p = req->authority; fc.req.host.n = req->authority_len;
    fc.req.body = (const char *)req->body;
    fc.req.body_len = req->body_len;
    fc.req.minor = 1;
    fc.req.keep_alive = 0;
    {
        Buffer gwh = {0}, tr = {0};
        int async_rc = 0; /* 0 = response in fc.out, 1 = deferred, 2 = resp filled */
        buffer_printf(&gwh, "%.*s %.*s HTTP/1.1\r\n",
                      (int)req->method_len, req->method,
                      (int)req->path_len, req->path);
        buffer_puts(&gwh, "host: ");
        if (req->authority && req->authority_len)
            buffer_append(&gwh, req->authority, req->authority_len);
        else
            buffer_puts(&gwh, "localhost");
        buffer_puts(&gwh, "\r\n");
        for (i = 0; i < req->header_count; i++) {
            const HHeader *h = &req->headers[i];
            Slice v = { h->value ? h->value : "", h->value_len };
            if (!h->name || !h->name_len || h->name[0] == ':') continue;
            if (slice_ieq((Slice){h->name, h->name_len}, "host") ||
                slice_ieq((Slice){h->name, h->name_len}, "content-length") ||
                slice_ieq((Slice){h->name, h->name_len}, "expect"))
                goto hdr_fields;
            buffer_append(&gwh, h->name, h->name_len);
            buffer_puts(&gwh, ": ");
            if (h->value_len) buffer_append(&gwh, h->value, h->value_len);
            buffer_puts(&gwh, "\r\n");
hdr_fields:
            if (h->name_len == 5 && memcmp(h->name, "range", 5) == 0) {
                if (!fc.req.range.p) fc.req.range = v;
            } else if (h->name_len == 13 &&
                       memcmp(h->name, "if-none-match", 13) == 0) {
                if (!fc.req.if_none_match.p) fc.req.if_none_match = v;
            } else if (h->name_len == 17 &&
                       memcmp(h->name, "if-modified-since", 17) == 0) {
                if (!fc.req.if_modified_since.p)
                    fc.req.if_modified_since = v;
            } else if (h->name_len == 8 &&
                       memcmp(h->name, "if-match", 8) == 0) {
                if (!fc.req.if_match.p) fc.req.if_match = v;
            } else if (h->name_len == 20 &&
                       memcmp(h->name, "if-unmodified-since", 20) == 0) {
                if (!fc.req.if_unmodified_since.p)
                    fc.req.if_unmodified_since = v;
            } else if (h->name_len == 8 &&
                       memcmp(h->name, "if-range", 8) == 0) {
                if (!fc.req.if_range.p) fc.req.if_range = v;
            } else if (h->name_len == 15 &&
                       memcmp(h->name, "accept-encoding", 15) == 0) {
                if (!fc.req.has_accept_encoding) {
                    fc.req.accept_encoding = v;
                    fc.req.has_accept_encoding = 1;
                }
            } else if (h->name_len == 12 &&
                       memcmp(h->name, "content-type", 12) == 0) {
                if (!fc.req.content_type.p) fc.req.content_type = v;
            } else if (h->name_len == 20 &&
                       memcmp(h->name, "available-dictionary", 20) == 0) {
                if (!fc.req.available_dictionary.p)
                    fc.req.available_dictionary = v;
            } else if (h->name_len == 13 &&
                       memcmp(h->name, "dictionary-id", 13) == 0) {
                if (!fc.req.dictionary_id.p) fc.req.dictionary_id = v;
            } else if (h->name_len == 13 &&
                       memcmp(h->name, "cache-control", 13) == 0) {
                if (quic_cc_no_cache(v)) fc.req.cache_no_cache = 1;
            } else if (h->name_len == 6 &&
                       memcmp(h->name, "pragma", 6) == 0) {
                if (quic_cc_no_cache(v)) fc.req.cache_no_cache = 1;
            } else if (h->name_len == 10 &&
                       memcmp(h->name, "user-agent", 10) == 0) {
                if (!fc.req.user_agent.p) fc.req.user_agent = v;
            } else if (h->name_len == 7 &&
                       memcmp(h->name, "referer", 7) == 0) {
                if (!fc.req.referer.p) fc.req.referer = v;
            } else if (h->name_len == 14 &&
                       memcmp(h->name, "x-request-id", 14) == 0) {
                if (!fc.req.x_request_id.p) fc.req.x_request_id = v;
            }
        }
        if (req->body_len)
            buffer_printf(&gwh, "content-length: %zu\r\n", req->body_len);
        buffer_puts(&gwh, "\r\n");
        fc.req.header_len = gwh.len;
        fc.req.wire_len = gwh.len + req->body_len;
        if (req->trailer_count && req->trailers) {
            size_t ti;
            for (ti = 0; ti < req->trailer_count; ti++) {
                const HHeader *h = &req->trailers[ti];
                if (!h->name || !h->name_len) continue;
                buffer_append(&tr, h->name, h->name_len);
                buffer_puts(&tr, ": ");
                if (h->value && h->value_len)
                    buffer_append(&tr, h->value, h->value_len);
                buffer_puts(&tr, "\r\n");
            }
            if (tr.len)
                fc.req.trailers = (Slice){ tr.data, tr.len };
        }
        r = http_decode_path(fc.req.target, fc.path, sizeof(fc.path), &query);
        gateway_reset_request(&fc);
        if (gateway_apply_request(&fc, gwh.data ? gwh.data : "", gwh.len)) {
            async_rc = 0;
        } else if (r) {
            send_error(&fc, r);
        } else if (builtin_endpoint_path(site, fc.path)) {
            serve_builtin_endpoint(&fc, builtin_endpoint_path(site, fc.path));
        } else if (req->is_connect) {
            /* Extended CONNECT :protocol=websocket (RFC 9220). */
            Route *route = config_route(site, fc.path);
            if (!route || route->type != ROUTE_WS) {
                send_error(&fc, 404);
            } else {
                QuicH3Req *qr = calloc(1, sizeof(*qr));
                int stt = 0;
                WsTunnel *ws;
                if (!qr) {
                    send_error(&fc, 500);
                } else {
                    qr->hs = ctx->hs;
                    qr->li = ctx->li;
                    qr->stream_id = req->stream_id;
                    qr->site = site;
                    qr->kind = 1;
                    qr->fd = -1;
                    qr->deadline = now_ms() +
                        (uint64_t)(site->backend_timeout ? site->backend_timeout
                                                        : 60u) * 1000u;
                    qr->io.ctx = qr;
                    qr->io.write = quic_h3_sink_write;
                    qr->io.read = quic_h3_sink_read;
                    ws = ws_create_h2(route,
                                      (Slice){ req->path, req->path_len },
                                      fc.client, &qr->io, &stt);
                    if (!ws) {
                        quic_h3_req_unlink_free(qr);
                        send_error(&fc, stt ? stt : 502);
                    } else {
                        qr->ws = ws;
                        qr->fd = ws_fd(ws);
                        qr->next = ctx->hs->h3_reqs;
                        ctx->hs->h3_reqs = qr;
                        quic_h3_req_ep_update(qr);
                        if (qr->fd < 0 || !qr->ep_done) {
                            quic_h3_req_unlink_free(qr);
                            send_error(&fc, 502);
                        } else {
                            resp->status = 200;
                            resp->body_fd = -1;
                            async_rc = 2;
                        }
                    }
                }
            }
        } else {
            Route *route = config_route(site, fc.path);
            if (!route) {
                serve_static(&fc);
                gateway_filter_response(&fc);
            } else if (route->type == ROUTE_PROXY ||
                       route->type == ROUTE_FASTCGI) {
                QuicH3Req *qr = calloc(1, sizeof(*qr));
                const char *raw_headers = fc.gw_req_headers_active
                                              ? fc.gw_req_headers.data
                                              : (gwh.data ? gwh.data : "");
                if (!qr) {
                    send_error(&fc, 500);
                } else {
                    Backend *b;
                    HttpRequest req2 = fc.req;
                    if (fc.gw_req_headers_active) {
                        req2.header_len = fc.gw_req_headers.len;
                        req2.wire_len = fc.gw_req_headers.len +
                                        fc.req.body_len;
                    }
                    qr->hs = ctx->hs;
                    qr->li = ctx->li;
                    qr->stream_id = req->stream_id;
                    qr->site = site;
                    qr->kind = 0;
                    qr->fd = -1;
                    qr->deadline = now_ms() +
                        (uint64_t)(site->backend_timeout ? site->backend_timeout
                                                        : 60u) * 1000u;
                    qr->io.ctx = qr;
                    qr->io.write = quic_h3_sink_write;
                    qr->io.read = quic_h3_sink_read;
                    memset(&qr->rc, 0, sizeof(qr->rc));
                    qr->rc.site = site;
                    qr->rc.cache = &caches[site - cfg.sites];
                    qr->rc.fake = 1;
                    qr->rc.ctl_slot = UINT32_MAX;
                    qr->rc.state = 1;
                    snprintf(qr->rc.client, sizeof(qr->rc.client), "%s",
                             fc.client);
                    b = backend_create(route->type, route, &req2,
                                       raw_headers, fc.client, "",
                                       actual_port, fc.path, &qr->io);
                    if (!b) {
                        quic_h3_req_unlink_free(qr);
                        send_error(&fc, 502);
                    } else {
                        qr->backend = b;
                        qr->rc.backend = b;
                        qr->fd = backend_fd(b);
                        quic_h3_req_freeze(qr, &req2, fc.path, fc.api_key_id,
                                           fc.client, fc.req_id);
                        qr->next = ctx->hs->h3_reqs;
                        ctx->hs->h3_reqs = qr;
                        quic_h3_req_ep_update(qr);
                        if (qr->fd < 0 || !qr->ep_done) {
                            quic_h3_req_unlink_free(qr);
                            send_error(&fc, 502);
                        } else {
                            async_rc = 1;
                        }
                    }
                }
            } else {
                /* WebSocket routes require extended CONNECT over HTTP/3. */
                send_error(&fc, 501);
            }
        }
        buffer_free(&tr);
        buffer_free(&gwh);
        if (async_rc == 1) return H3_SERVE_DEFERRED;
        if (async_rc == 2) return 0;
    }

    raw = fc.out.data;
    rawlen = fc.out.len;
    for (pos = 0; raw && pos + 4 <= rawlen; pos++) {
        if (raw[pos] == '\r' && raw[pos + 1] == '\n' &&
            raw[pos + 2] == '\r' && raw[pos + 3] == '\n') {
            hdr_end = raw + pos;
            hdrlen = pos + 4;
            break;
        }
    }
    if (!hdr_end || rawlen < 12 || memcmp(raw, "HTTP/1.1 ", 9) != 0)
        goto fail;
    {
        int st = 0, digits = 0;
        for (pos = 9; pos < rawlen && raw[pos] >= '0' && raw[pos] <= '9';
             pos++) {
            st = st * 10 + (raw[pos] - '0');
            if (++digits > 3) break;
        }
        if (digits != 3 || st < 100 || st > 599) goto fail;
        status = st;
    }
    resp->headers = calloc(64, sizeof(HHeader));
    if (!resp->headers) goto fail;
    {
        char *line = raw;
        char *nl = memchr(line, '\n', (size_t)(hdr_end - line));
        if (!nl) goto fail;
        line = nl + 1;
        while (line < hdr_end) {
            char *end;
            char *colon;
            char *v;
            char *ve;
            size_t nlen, vlen, k;
            char *nm;
            nl = memchr(line, '\n', (size_t)(hdr_end - line));
            end = nl ? nl : hdr_end;
            if (end > line && end[-1] == '\r') end--;
            if (end > line) {
                colon = memchr(line, ':', (size_t)(end - line));
                if (!colon) goto fail;
                nlen = (size_t)(colon - line);
                v = colon + 1;
                ve = end;
                while (v < ve && (*v == ' ' || *v == '\t')) v++;
                while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                vlen = (size_t)(ve - v);
                nm = malloc(nlen + 1);
                if (!nm) goto fail;
                for (k = 0; k < nlen; k++) {
                    char ch = line[k];
                    if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
                    nm[k] = ch;
                }
                nm[nlen] = 0;
                if (!(nlen == 10 && memcmp(nm, "connection", 10) == 0) &&
                    !(nlen == 10 && memcmp(nm, "keep-alive", 10) == 0) &&
                    !(nlen == 16 && memcmp(nm, "proxy-connection", 16) == 0) &&
                    !(nlen == 17 && memcmp(nm, "transfer-encoding", 17) == 0) &&
                    !(nlen == 7 && memcmp(nm, "upgrade", 7) == 0)) {
                    HHeader *h;
                    if (clen >= 64) { free(nm); goto fail; }
                    h = &resp->headers[clen];
                    h->name = nm;
                    h->name_len = nlen;
                    h->value = malloc(vlen + 1);
                    if (!h->value) { free(nm); goto fail; }
                    if (vlen) memcpy(h->value, v, vlen);
                    h->value[vlen] = 0;
                    h->value_len = vlen;
                    clen++;
                } else {
                    free(nm);
                }
            }
            line = nl ? nl + 1 : hdr_end;
        }
    }
    if (fc.entry && !fc.entry->data && fc.file_rem > 0) {
        /* Stream large/uncached file bodies instead of buffering them. */
        size_t want = (size_t)fc.file_rem;
        int dfd = dup((int)fc.entry->file);
        if (dfd < 0) goto fail;
        stream_fd = dfd;
        stream_off = fc.file_off;
        stream_len = want;
    } else if (rawlen > hdrlen) {
        body_len = rawlen - hdrlen;
        body = malloc(body_len);
        if (!body) goto fail;
        memcpy(body, raw + hdrlen, body_len);
    }
    if (fc.entry) { cache_release(fc.cache, fc.entry); fc.entry = NULL; }
    buffer_free(&fc.gw_req_headers);
    buffer_free(&fc.out);
    resp->status = status;
    resp->header_count = clen;
    resp->body = body;
    resp->body_len = body_len;
    if (stream_fd >= 0) {
        resp->body_fd = stream_fd;
        resp->body_fd_off = stream_off;
        resp->body_fd_len = stream_len;
    }
    return 0;
fail:
    if (stream_fd >= 0) close(stream_fd);
    if (fc.entry) { cache_release(fc.cache, fc.entry); fc.entry = NULL; }
    buffer_free(&fc.gw_req_headers);
    if (resp->headers) {
        hpack_headers_free(resp->headers, clen);
        free(resp->headers);
        resp->headers = NULL;
    }
    free(body);
    buffer_free(&fc.out);
    return -1;
}

static void quic_h3_start_if_ready(QuicHs *hs) {
    if (hs && hs->done && hs->h3 && !hs->h3_started) {
        uint64_t rc;
        hs->h3_started = 1;
        rc = h3_conn_start(hs->h3);
        if (rc) hs->h3_error = rc;
    }
}

/* ---------- RFC 9002 / CUBIC recovery callbacks ---------- */

static void quic_rec_on_acked(void *arg, int space, uint64_t pn, uint64_t user) {
    (void)arg; (void)space; (void)pn;
    quic_sent_rec_free((QuicSentRec *)(uintptr_t)user);
}

static void quic_rec_on_discarded(void *arg, int space, uint64_t pn,
                                  uint64_t user) {
    (void)arg; (void)space; (void)pn;
    quic_sent_rec_free((QuicSentRec *)(uintptr_t)user);
}

static void quic_rec_on_lost(void *arg, int space, uint64_t pn, uint64_t user) {
    QuicHs *hs = (QuicHs *)arg;
    QuicSentRec *rec = (QuicSentRec *)(uintptr_t)user;
    size_t off = 0;
    (void)space; (void)pn;
    if (!hs || !rec) return;
    while (off < rec->len) {
        QuicFrame f;
        size_t consumed = 0;
        if (quic_frame_decode(rec->payload + off, rec->len - off, &f,
                              &consumed) != 0)
            break;
        off += consumed;
        if (f.type == QUIC_FRAME_CRYPTO && f.data_len > 0) {
            int lvl = rec->level;
            QuicCryptoRetx *cr;
            if (lvl < 0 || lvl > 3) continue;
            cr = calloc(1, sizeof(*cr));
            if (!cr) continue;
            cr->base = malloc(f.data_len);
            if (!cr->base) { free(cr); continue; }
            memcpy(cr->base, f.data, f.data_len);
            cr->offset = f.offset;
            cr->data = cr->base;
            cr->len = f.data_len;
            if (hs->crypto_retx_tail[lvl])
                hs->crypto_retx_tail[lvl]->next = cr;
            else
                hs->crypto_retx_head[lvl] = cr;
            hs->crypto_retx_tail[lvl] = cr;
        } else if ((f.type & 0xf8u) == QUIC_FRAME_STREAM) {
            QuicTxStream *tse = quic_tx_stream_find(hs, f.stream_id);
            QuicTxItem *it;
            if (tse && tse->cancelled) continue;
            it = quic_tx_item_alloc();
            if (!it) continue;
            if (f.data_len) {
                it->base = malloc(f.data_len);
                if (!it->base) { quic_tx_item_free(it); continue; }
                memcpy(it->base, f.data, f.data_len);
                it->data = it->base;
            }
            it->stream_id = f.stream_id;
            it->offset = f.offset;
            it->len = f.data_len;
            it->fin = f.fin;
            it->retransmit = 1;
            /* Retransmissions take priority over queued new data: a new
             * stream item blocked at its flow-control limit must not strand
             * retransmissions needed to fill receive holes (which would
             * otherwise prevent the peer from consuming and granting more
             * stream credit). */
            if (hs->tx_head) {
                it->next = hs->tx_head;
                hs->tx_head = it;
            } else {
                hs->tx_head = hs->tx_tail = it;
            }
            hs->tx_bytes += f.data_len;
        } else if (f.type == QUIC_FRAME_HANDSHAKE_DONE) {
            hs->handshake_done_sent = 0;
            hs->send_handshake_done = 1;
        }
    }
    quic_sent_rec_free(rec);
}

static void quic_hs_discard_handshake_spaces(QuicHs *hs) {
    if (!hs || hs->spaces_discarded) return;
    hs->spaces_discarded = 1;
    quic_recovery_discard_space(&hs->recovery, 0);
    quic_recovery_discard_space(&hs->recovery, 1);
}

static QuicHs *quic_hs_create(int li, QuicUdpConn *c, const QuicHeader *h) {
    QuicHs *hs;
    uint8_t tp[256];
    size_t tplen = 0;
    MfQuicTlsCb cb;
    char err[128] = "";
    QuicInitialKeys ik;
    int i;

    if (!tls_ctx || !c || !h || h->scid_len > 20) return NULL;
    /* Initial keys: client keys read client->server packets, server keys
     * write server->client packets (RFC 9001 §5.2; DCID = post-Retry SCID). */
    if (quic_derive_initial_keys(h->dcid, h->dcid_len, &ik) != 0) return NULL;
    hs = mf_aligned_calloc(64, sizeof(*hs));
    if (!hs) return NULL;
    for (i = 0; i < 4; i++) quic_crypto_init(&hs->rx[i]);
    for (i = 0; i < 3; i++) quic_ack_init(&hs->ack[i]);
    quic_streams_init(&hs->streams, 1, 4u * 1024u * 1024u,
                      64u * 1024u * 1024u, 1024u * 1024u,
                      4u * 1024u * 1024u);
    hs->h3ctx.hs = hs;
    hs->h3ctx.c = c;
    hs->h3ctx.li = li;
    hs->max_streams_bidi = 64;
    {
        QuicRecoveryCallbacks rcb;
        rcb.arg = hs;
        rcb.on_acked = quic_rec_on_acked;
        rcb.on_lost = quic_rec_on_lost;
        rcb.on_discarded = quic_rec_on_discarded;
        quic_recovery_init(&hs->recovery, &rcb, 1200);
    }
    memcpy(hs->peer_scid, h->scid, h->scid_len);
    hs->peer_scid_len = h->scid_len;
    memset(hs->peer_cids, 0, sizeof(hs->peer_cids));
    hs->peer_cids[0].used = 1;
    hs->peer_cids[0].seq = 0;
    hs->peer_cids[0].cid_len = h->scid_len;
    if (h->scid_len)
        memcpy(hs->peer_cids[0].cid, h->scid, h->scid_len);
    hs->peer_cur_seq = 0;
    hs->peer_retire_prior_to = 0;
    quic_init_to_packet_keys(&ik.client, &hs->read_keys[MF_QUIC_ENC_INITIAL]);
    quic_init_to_packet_keys(&ik.server, &hs->write_keys[MF_QUIC_ENC_INITIAL]);
    hs->have_read[MF_QUIC_ENC_INITIAL] = 1;
    hs->have_write[MF_QUIC_ENC_INITIAL] = 1;
    if (quic_build_local_tp(c, tp, sizeof(tp), &tplen) != 0) {
        free(hs);
        return NULL;
    }
    memset(&cb, 0, sizeof(cb));
    cb.arg = hs;
    cb.send_crypto = quic_hs_send_crypto;
    cb.yield_secret = quic_hs_yield_secret;
    cb.got_transport_params = quic_hs_got_tp;
    cb.alert = quic_hs_alert;
    hs->qtls = mf_quic_tls_new(tls_ctx, &cb, tp, tplen, err, sizeof(err));
    if (!hs->qtls) {
        free(hs);
        return NULL;
    }
    {
        H3Callbacks hcb;
        H3Settings ls;
        memset(&hcb, 0, sizeof(hcb));
        hcb.arg = &hs->h3ctx;
        hcb.send_stream = quic_h3_send_stream;
        hcb.serve = quic_h3_serve_bridge;
        hcb.connect_data = quic_h3_connect_data_cb;
        hcb.stream_reset = quic_h3_stream_reset_cb;
        hcb.wt_stream = quic_h3_wt_stream_cb;
        hcb.wt_datagram = quic_h3_wt_datagram_cb;
        hcb.send_datagram = quic_h3_send_datagram_cb;
        h3_settings_defaults(&ls);
        ls.max_field_section_size = 65536;
        ls.has_max_field_section_size = 1;
        ls.qpack_max_table_capacity = 0;
        ls.qpack_blocked_streams = 0;
        ls.enable_connect_protocol = 1;
        ls.h3_datagram = 1;
        ls.enable_webtransport = 1;
        ls.wt_initial_max_streams_uni = 16;
        ls.wt_initial_max_streams_bidi = 16;
        ls.wt_initial_max_data = 1024u * 1024u;
        hs->h3 = h3_conn_new(&hcb, &ls);
        if (!hs->h3) {
            quic_hs_free(hs);
            return NULL;
        }
    }
    c->hs = hs;
    return hs;
}

static int quic_space_for_level(int level) {
    return level == MF_QUIC_ENC_INITIAL ? 0
         : (level == MF_QUIC_ENC_HANDSHAKE ? 1 : 2);
}

/* Replenish QUIC receive flow-control credit after H3 consumed `n` bytes.
 * Frames are queued for the next 1-RTT packet; the small ctrl buffer is
 * bounded so a burst cannot delay real stream output. */
static void quic_grant_stream_credit(QuicHs *hs, uint64_t stream_id,
                                     uint64_t n) {
    QuicStream *st;
    uint8_t buf[32];
    int len;
    if (!hs || !n) return;
    if (hs->ctrl.len > 1024) return;
    st = quic_streams_find(&hs->streams, stream_id);
    if (hs->ctrl.len > 900) return;
    if (st) {
        if (st->rx_max > UINT64_MAX - n) return;
        st->rx_max += n;
        len = quic_frame_encode_max_stream_data(buf, sizeof(buf), stream_id,
                                               st->rx_max);
        if (len > 0 && buffer_append(&hs->ctrl, buf, (size_t)len) != 0) {
            hs->failed = 1;
            return;
        }
    }
    if (hs->streams.rx_max_data > UINT64_MAX - n) return;
    hs->streams.rx_max_data += n;
    len = quic_frame_encode_max_data(buf, sizeof(buf),
                                     hs->streams.rx_max_data);
    if (len > 0 && buffer_append(&hs->ctrl, buf, (size_t)len) != 0)
        hs->failed = 1;
}

static void quic_hs_drop_tx_stream(QuicHs *hs, uint64_t stream_id) {
    QuicTxItem **pp = &hs->tx_head;
    QuicTxItem *prev = NULL;
    QuicTxStream *tse;
    while (*pp) {
        QuicTxItem *it = *pp;
        if (it->stream_id == stream_id) {
            *pp = it->next;
            if (hs->tx_tail == it) hs->tx_tail = prev;
            if (hs->tx_bytes >= it->len) hs->tx_bytes -= it->len;
            else hs->tx_bytes = 0;
            quic_tx_item_free(it);
        } else {
            prev = it;
            pp = &it->next;
        }
    }
    tse = quic_tx_stream_find(hs, stream_id);
    if (tse) {
        tse->cancelled = 1;
        tse->fin_queued = 1;
        tse->off = tse->sent;
    }
}

/* Decrypt one protected packet at `level` and feed any CRYPTO frames into the
 * per-level reassembly stream. Returns 1 when new CRYPTO bytes were queued. */
static int quic_hs_on_packet(QuicHs *hs, const uint8_t *pkt, size_t pkt_len,
                             int is_long, int level, size_t pn_offset) {
    int space = quic_space_for_level(level);
    uint8_t work[4096], plain[4096];
    size_t pt_len = 0, hdr_len = 0, off;
    uint64_t pn = 0;
    int new_crypto = 0;

    if (!hs || pkt_len < 2 || pkt_len > sizeof(work)) return 0;
    if (!hs->have_read[level]) return 0;
    if (!is_long && level == MF_QUIC_ENC_APPDATA && hs->app_keys_ready) {
        if (!quic_hs_unprotect_app(hs, pkt, pkt_len, (int)pn_offset, work,
                                   plain, &pt_len, &pn, &hdr_len)) {
            return 0;
        }
    } else {
        memcpy(work, pkt, pkt_len);
        if (quic_packet_unprotect(&hs->read_keys[level], is_long,
                                  hs->have_rx_pn[space] ? hs->largest_rx_pn[space] : UINT64_MAX,
                                  work, pkt_len, (int)pn_offset, plain, pkt_len,
                                  &pt_len, &pn, &hdr_len) != 0) {
            return 0;
        }
    }
    {
        int ack_was_needed = hs->ack[space].ack_needed;
        int ack_eliciting = 0;
        (void)quic_ack_record(&hs->ack[space], pn);
        if (!hs->have_rx_pn[space] || pn > hs->largest_rx_pn[space]) {
            hs->largest_rx_pn[space] = pn;
            hs->have_rx_pn[space] = 1;
        }
        off = 0;
        while (off < pt_len) {
            QuicFrame f;
            size_t consumed = 0;
            if (quic_frame_decode(plain + off, pt_len - off, &f, &consumed) != 0)
                break;
            off += consumed;
            /* RFC 9000 §13.2: ACK, PADDING and CONNECTION_CLOSE frames are
             * not ack-eliciting; do not send ACK-only packets in response
             * to a packet containing only those frames (in particular,
             * acknowledge peer ACKs only when carrying other frames). */
            if (f.type != QUIC_FRAME_ACK && f.type != QUIC_FRAME_ACK_ECN &&
                f.type != QUIC_FRAME_PADDING &&
                f.type != QUIC_FRAME_CONNECTION_CLOSE &&
                f.type != QUIC_FRAME_CONNECTION_CLOSE_APP)
                ack_eliciting = 1;
        if (f.type == QUIC_FRAME_CRYPTO) {
            if (f.data_len == 0) continue;
            if (quic_crypto_receive(&hs->rx[level], f.offset, f.data, f.data_len) != 0) {
                hs->failed = 1;
                break;
            }
            new_crypto = 1;
        } else if (f.type == QUIC_FRAME_ACK || f.type == QUIC_FRAME_ACK_ECN) {
            QuicAckRange ranges[16];
            size_t nr = 0, ri;
            uint64_t delay_us = f.ack_delay;
            unsigned exp = hs->peer_tp_ok
                               ? (unsigned)hs->peer_tp.ack_delay_exponent : 3u;
            if (exp > 20) exp = 20;
            if (delay_us > (UINT64_MAX >> exp)) delay_us = UINT64_MAX;
            else delay_us <<= exp;
            for (ri = 0; ri < f.ack_nranges && nr < 16; ri++) {
                ranges[nr].lo = f.ack_lo[ri];
                ranges[nr].hi = f.ack_hi[ri];
                nr++;
            }
            if (nr == 0) {
                ranges[0].lo = ranges[0].hi = f.stream_id;
                nr = 1;
            }
            (void)quic_recovery_on_ack(&hs->recovery, space, f.stream_id,
                                       delay_us, now_us(), ranges, nr);
            if (space == 2 && hs->app_keys_ready &&
                !hs->write_phase_acked &&
                f.stream_id >= hs->write_phase_first_pn)
                hs->write_phase_acked = 1;
        } else if ((level == MF_QUIC_ENC_APPDATA ||
                    level == MF_QUIC_ENC_EARLY) &&
                   (f.type & 0xf8u) == QUIC_FRAME_STREAM) {
            uint64_t nb = 0;
            int was_fin = 0;
            {
                QuicStream *pre = quic_streams_find(&hs->streams, f.stream_id);
                if (pre) was_fin = pre->fin_recv;
            }
            if (quic_streams_on_stream(&hs->streams, f.stream_id, f.offset,
                                       f.data_len, f.fin, &nb) != 0) {
                hs->failed = 1;
                break;
            }
            if (hs->h3) {
                uint64_t he = h3_conn_on_stream(hs->h3, f.stream_id, f.offset,
                                                f.data, f.data_len, f.fin);
                if (he) { hs->h3_error = he; break; }
            }
            if (nb) quic_grant_stream_credit(hs, f.stream_id, nb);
            if (f.fin && !was_fin && (f.stream_id & 3u) == 0 &&
                hs->ctrl.len <= 900) {
                /* Grant one more client-initiated bidirectional stream as
                 * streams complete (the QUIC stream table recycles slots). */
                uint8_t fbuf[16];
                size_t o = 0;
                int n1, n2;
                hs->max_streams_bidi++;
                n1 = quic_varint_encode(fbuf, sizeof(fbuf),
                                        QUIC_FRAME_MAX_STREAMS_BIDI);
                n2 = n1 > 0 ? quic_varint_encode(fbuf + n1,
                                                 sizeof(fbuf) - (size_t)n1,
                                                 hs->max_streams_bidi) : -1;
                if (n1 > 0 && n2 > 0 &&
                    buffer_append(&hs->ctrl, fbuf, (size_t)(n1 + n2)) != 0)
                    hs->failed = 1;
                (void)o;
            }
        } else if ((level == MF_QUIC_ENC_APPDATA ||
                    level == MF_QUIC_ENC_EARLY) &&
                   (f.type == QUIC_FRAME_DATAGRAM ||
                    f.type == QUIC_FRAME_DATAGRAM_LEN)) {
            if (hs->h3) {
                uint64_t he = h3_conn_on_datagram(hs->h3, f.data, f.data_len);
                if (he) { hs->h3_error = he; break; }
            }
        } else if (f.type == QUIC_FRAME_MAX_DATA) {
            if (f.limit > hs->tx_max_data) hs->tx_max_data = f.limit;
        } else if (f.type == QUIC_FRAME_MAX_STREAM_DATA) {
            QuicTxStream *tse = quic_tx_stream_find(hs, f.stream_id);
            if (tse && f.limit > tse->max) tse->max = f.limit;
        } else if (f.type == QUIC_FRAME_NEW_CONNECTION_ID) {
            if (quic_peer_new_cid(hs, &f) != 0) {
                hs->conn_error = QUIC_ERR_PROTOCOL_VIOLATION;
                break;
            }
        } else if (f.type == QUIC_FRAME_RETIRE_CONNECTION_ID) {
            int rr = hs->h3ctx.c ? quic_local_cid_retire(hs->h3ctx.c,
                                                         f.seq) : -1;
            if (rr < 0) {
                hs->conn_error = QUIC_ERR_PROTOCOL_VIOLATION;
                break;
            }
            if (rr > 0 && hs->h3ctx.c)
                quic_issue_cids(hs->h3ctx.c, hs);
        } else if (f.type == QUIC_FRAME_PATH_CHALLENGE) {
            uint8_t fb[16];
            int fn = f.data_len == 8
                         ? quic_frame_encode_path_response(fb, sizeof(fb),
                                                           f.data)
                         : -1;
            if (fn <= 0 || hs->ctrl.len + (size_t)fn > 900 ||
                buffer_append(&hs->ctrl, fb, (size_t)fn) != 0) {
                hs->conn_error = QUIC_ERR_FRAME_ENCODING_ERROR;
                break;
            }
        } else if (f.type == QUIC_FRAME_PATH_RESPONSE) {
            /* No active path-validation probe outstanding: ignored. */
        } else if (f.type == QUIC_FRAME_RESET_STREAM) {
            if (quic_streams_on_reset(&hs->streams, f.stream_id,
                                      f.final_size) != 0) {
                hs->failed = 1;
                break;
            }
            quic_hs_drop_tx_stream(hs, f.stream_id);
            if (hs->h3)
                h3_conn_on_stream_reset(hs->h3, f.stream_id, f.error_code);
        } else if (f.type == QUIC_FRAME_STOP_SENDING) {
            uint64_t sid = f.stream_id;
            if ((sid & 3u) == 2u ||
                ((sid & 3u) == 3u &&
                 !quic_streams_find(&hs->streams, sid))) {
                hs->failed = 1;
                break;
            }
            {
                QuicTxStream *tse = quic_tx_stream_find(hs, sid);
                uint64_t final_size = tse ? tse->sent : 0;
                uint8_t fb[64];
                int fn = quic_frame_encode_reset_stream(fb, sizeof(fb), sid,
                                                        f.error_code,
                                                        final_size);
                if (fn > 0 && hs->ctrl.len <= 900 &&
                    buffer_append(&hs->ctrl, fb, (size_t)fn) != 0) {
                    hs->failed = 1;
                    break;
                }
            }
            quic_hs_drop_tx_stream(hs, sid);
            if (hs->h3)
                h3_conn_on_stream_reset(hs->h3, sid, f.error_code);
        } else if (f.type == QUIC_FRAME_CONNECTION_CLOSE ||
                   f.type == QUIC_FRAME_CONNECTION_CLOSE_APP) {
            hs->failed = 1;
            break;
        }
        }
        hs->ack[space].ack_needed = ack_eliciting ? 1 : ack_was_needed;
    }
    return new_crypto;
}

static void quic_hs_drive(QuicHs *hs);

/* Process coalesced QUIC packets in one UDP datagram. */
static void quic_hs_process_datagram(QuicHs *hs, const QuicUdpConn *c,
                                     const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        QuicHeader hx;
        if (quic_header_parse(buf + off, len - off, c->scid_len, &hx) != 0)
            break;
        if (hx.is_long) {
            size_t pkt_len;
            if (hx.version != QUIC_VERSION_V1) break;
            if (hx.length > len - off - hx.header_len) break;
            pkt_len = hx.header_len + (size_t)hx.length;
            if (hx.packet_type == QUIC_PKT_INITIAL) {
                quic_hs_on_packet(hs, buf + off, pkt_len, 1,
                                  MF_QUIC_ENC_INITIAL, hx.pn_offset);
                if (hs->qtls && !hs->failed && !hs->h3_error && !hs->done)
                    quic_hs_drive(hs);
            } else if (hx.packet_type == QUIC_PKT_HANDSHAKE) {
                quic_hs_on_packet(hs, buf + off, pkt_len, 1,
                                  MF_QUIC_ENC_HANDSHAKE, hx.pn_offset);
                if (hs->qtls && !hs->failed && !hs->h3_error)
                    quic_hs_drive(hs);
            } else if (hx.packet_type == QUIC_PKT_0RTT &&
                       hs->have_read[MF_QUIC_ENC_EARLY]) {
                quic_hs_on_packet(hs, buf + off, pkt_len, 1,
                                  MF_QUIC_ENC_EARLY, hx.pn_offset);
            }
            off += pkt_len;
        } else {
            if (hs->have_read[MF_QUIC_ENC_APPDATA])
                quic_hs_on_packet(hs, buf + off, len - off, 0,
                                  MF_QUIC_ENC_APPDATA, 1 + c->scid_len);
            break;
        }
    }
}

/* Feed contiguous CRYPTO bytes to the TLS engine and drive the handshake. */
static void quic_hs_drive(QuicHs *hs) {
    uint8_t tmp[2048];
    int lvl;

    if (!hs || !hs->qtls || hs->failed) return;
    for (lvl = 0; lvl < 4; lvl++) {
        for (;;) {
            size_t avail = quic_crypto_available(&hs->rx[lvl]);
            size_t want, got;
            if (avail == 0) break;
            want = avail < sizeof(tmp) ? avail : sizeof(tmp);
            got = quic_crypto_consume(&hs->rx[lvl], tmp, want);
            if (got == 0) break;
            if (mf_quic_tls_feed(hs->qtls, lvl, tmp, got) != 0) {
                hs->failed = 1;
                return;
            }
        }
    }
    {
        int r = mf_quic_tls_handshake(hs->qtls);
        if (r < 0) hs->failed = 1;
        else if ((r == 1 || mf_quic_tls_done(hs->qtls)) &&
                 hs->have_app_read && !hs->done) {
            hs->done = 1;
            hs->send_handshake_done = 1;
        }
        if (hs->done && !hs->failed) {
            quic_hs_discard_handshake_spaces(hs);
            quic_h3_start_if_ready(hs);
        }
    }
}

/* Build one protected packet for (level, space) if it has ACK/CRYPTO/done/
 * STREAM content. `pad` appends PADDING frames. Returns 1 if a packet was
 * written, 0 if nothing to send, -1 on error. */
static int quic_hs_build_packet(QuicUdpConn *c, QuicHs *hs, int level, int space,
                                size_t pad, uint8_t *out, size_t cap,
                                size_t *out_len) {
    uint8_t payload[1400], hdr[64], ackbuf[64];
    size_t plen = 0, hdr_len = 0;
    int ack_eliciting = 0, in_flight = pad ? 1 : 0;
    size_t payload_cap = (level == MF_QUIC_ENC_APPDATA) ? 1350u
                                                         : sizeof(payload);
    const int pn_len = 2;
    const int is_long = (level != MF_QUIC_ENC_APPDATA);
    const int ptype = (level == MF_QUIC_ENC_INITIAL) ? QUIC_PKT_INITIAL
                                                      : QUIC_PKT_HANDSHAKE;
    uint64_t pn = hs->next_pn[space];

    *out_len = 0;
    if (!hs->have_write[level]) return 0;
    if (hs->ack[space].ack_needed && hs->ack[space].nranges > 0) {
        int an = quic_ack_build_frame(&hs->ack[space], ackbuf, sizeof(ackbuf));
        if (an > 0) { memcpy(payload + plen, ackbuf, (size_t)an); plen += (size_t)an; }
    }
    if (hs->crypto_retx_head[level]) {
        QuicCryptoRetx *cr = hs->crypto_retx_head[level];
        size_t frame_hdr = quic_varint_len(cr->offset) + 3;
        size_t cap_chunk = (level == MF_QUIC_ENC_INITIAL) ? 1250 : 900;
        size_t chunk = cr->len;
        if (plen + frame_hdr + 4 < payload_cap) {
            size_t max_chunk = payload_cap - plen - frame_hdr - 4;
            int cn;
            if (chunk > max_chunk) chunk = max_chunk;
            if (chunk > cap_chunk) chunk = cap_chunk;
            cn = quic_frame_encode_crypto(payload + plen, payload_cap - plen,
                                          cr->offset, cr->data, chunk);
            if (cn > 0) {
                plen += (size_t)cn;
                ack_eliciting = 1;
                cr->offset += chunk;
                cr->data += chunk;
                cr->len -= chunk;
                if (cr->len == 0) {
                    hs->crypto_retx_head[level] = cr->next;
                    if (!hs->crypto_retx_head[level])
                        hs->crypto_retx_tail[level] = NULL;
                    free(cr->base);
                    free(cr);
                }
            }
        }
    } else if (hs->tx[level].len > 0) {
        size_t frame_hdr = quic_varint_len(hs->tx_off[level]) + 3;
        size_t max_chunk = payload_cap - plen - frame_hdr - 4;
        size_t chunk = hs->tx[level].len;
        int cn;
        if (chunk > max_chunk) chunk = max_chunk;
        /* Keep TLS ServerHello (can be ~1.2 KiB with PQ key shares) whole in
         * one Initial packet so the peer has Handshake keys before it reads
         * a coalesced Handshake packet. */
        {
            size_t cap_chunk = (level == MF_QUIC_ENC_INITIAL) ? 1250 : 900;
            if (chunk > cap_chunk) chunk = cap_chunk;
        }
        cn = quic_frame_encode_crypto(payload + plen, payload_cap - plen,
                                      hs->tx_off[level],
                                      (const uint8_t *)hs->tx[level].data, chunk);
        if (cn > 0) {
            plen += (size_t)cn;
            ack_eliciting = 1;
            hs->tx_off[level] += chunk;
            memmove(hs->tx[level].data, hs->tx[level].data + chunk,
                    hs->tx[level].len - chunk);
            hs->tx[level].len -= chunk;
        }
    }
    if (level == MF_QUIC_ENC_APPDATA && hs->send_handshake_done &&
        !hs->handshake_done_sent) {
        payload[plen++] = QUIC_FRAME_HANDSHAKE_DONE;
        hs->handshake_done_sent = 1;
        hs->send_handshake_done = 0;
        ack_eliciting = 1;
    }
    if (hs->pending_ping[space] && plen < payload_cap) {
        payload[plen++] = QUIC_FRAME_PING;
        hs->pending_ping[space] = 0;
        ack_eliciting = 1;
    }
    if (level == MF_QUIC_ENC_APPDATA && hs->dg_head) {
        QuicDgramItem *dg = hs->dg_head;
        size_t need = 1 + quic_varint_len(dg->len) + dg->len;
        if (need <= payload_cap - plen) {
            int n = quic_frame_encode_datagram(payload + plen,
                                               payload_cap - plen,
                                               dg->data, dg->len, 1);
            if (n > 0) {
                plen += (size_t)n;
                ack_eliciting = 1;
                hs->dg_head = dg->next;
                if (!hs->dg_head) hs->dg_tail = NULL;
                hs->dg_bytes = hs->dg_bytes > dg->len
                                   ? hs->dg_bytes - dg->len : 0;
                quic_dg_item_free(dg);
            }
        }
    }
    if (level == MF_QUIC_ENC_APPDATA && hs->ctrl.len &&
        plen + hs->ctrl.len <= payload_cap) {
        memcpy(payload + plen, hs->ctrl.data, hs->ctrl.len);
        plen += hs->ctrl.len;
        hs->ctrl.len = 0;
        ack_eliciting = 1;
    }
    if (level == MF_QUIC_ENC_APPDATA) {
        while (hs->tx_head && plen < payload_cap) {
            QuicTxItem *it = hs->tx_head;
            QuicTxStream *tse = quic_tx_stream_find(hs, it->stream_id);
            int n;
            if (it->len == 0) {
                n = quic_frame_encode_stream(payload + plen,
                                             payload_cap - plen,
                                             it->stream_id, it->offset,
                                             NULL, 0, it->fin, 1, 1);
                if (n <= 0) break;
                plen += (size_t)n;
                ack_eliciting = 1;
                hs->tx_head = it->next;
                if (!hs->tx_head) hs->tx_tail = NULL;
                quic_tx_item_free(it);
                continue;
            }
            if (payload_cap - plen <= 24) break;
            {
                uint64_t lim = hs->tx_max_data;
                size_t chunk = it->len;
                size_t maxc = payload_cap - plen - 24;
                if (!it->retransmit) {
                    if (tse && tse->max < lim) lim = tse->max;
                    if (tse && it->offset < tse->sent) {
                        /* Retransmission of already-counted bytes queued
                         * before the dedicated retransmit flag existed, or
                         * a partially sent item moved back by other paths. */
                        if (tse->sent < lim) lim = tse->sent;
                    } else {
                        uint64_t conn_left =
                            hs->tx_max_data > hs->tx_data_sent
                                ? hs->tx_max_data - hs->tx_data_sent : 0;
                        if (conn_left < UINT64_MAX - it->offset &&
                            it->offset + conn_left < lim)
                            lim = it->offset + conn_left;
                        else if (conn_left > UINT64_MAX - it->offset)
                            lim = UINT64_MAX;
                    }
                    if (it->offset >= lim) break;
                }
                if (chunk > maxc) chunk = maxc;
                if (!it->retransmit && (uint64_t)chunk > lim - it->offset)
                    chunk = (size_t)(lim - it->offset);
                if (chunk == 0) break;
                n = quic_frame_encode_stream(payload + plen,
                                             payload_cap - plen,
                                             it->stream_id, it->offset,
                                             it->data, chunk,
                                             it->fin && chunk == it->len,
                                             1, 1);
                if (n <= 0) break;
                plen += (size_t)n;
                ack_eliciting = 1;
                if (!it->retransmit) {
                    uint64_t endoff = it->offset + chunk;
                    uint64_t old_sent = tse ? tse->sent : 0;
                    if (tse && endoff > old_sent) {
                        uint64_t add = it->offset >= old_sent
                            ? (uint64_t)chunk : (endoff - old_sent);
                        if (hs->tx_data_sent <= UINT64_MAX - add)
                            hs->tx_data_sent += add;
                        else
                            hs->tx_data_sent = UINT64_MAX;
                        tse->sent = endoff;
                    }
                }
                if (hs->tx_bytes >= chunk) hs->tx_bytes -= chunk;
                else hs->tx_bytes = 0;
                if (chunk == it->len) {
                    hs->tx_head = it->next;
                    if (!hs->tx_head) hs->tx_tail = NULL;
                    quic_tx_item_free(it);
                } else {
                    it->data += chunk;
                    it->len -= chunk;
                    it->offset += chunk;
                }
            }
        }
    }
    if (plen == 0 && pad == 0) return 0;
    if (plen + pad > sizeof(payload)) return -1;
    if (pad) { memset(payload + plen, 0, pad); plen += pad; }
    {
        uint64_t length = (uint64_t)(pn_len + plen + 16);
        if (is_long) {
            int hl = quic_header_build_long(hdr, sizeof(hdr), ptype, QUIC_VERSION_V1,
                                            hs->peer_scid, hs->peer_scid_len,
                                            c->scid, c->scid_len, NULL, 0,
                                            length, pn_len);
            if (hl < 0) return -1;
            hdr_len = (size_t)hl;
        } else {
            int hl = quic_header_build_short(hdr, sizeof(hdr), hs->peer_scid,
                                             hs->peer_scid_len, pn_len);
            if (hl < 0) return -1;
            hdr_len = (size_t)hl;
            if (level == MF_QUIC_ENC_APPDATA && hs->app_keys_ready &&
                hs->app_phase)
                hdr[0] |= 0x04;
        }
    }
    if (quic_pn_encode(hdr + hdr_len, sizeof(hdr) - hdr_len, pn, pn_len) != pn_len)
        return -1;
    if (quic_packet_protect(&hs->write_keys[level], is_long, pn, pn_len,
                            hdr, hdr_len + (size_t)pn_len, (int)hdr_len,
                            payload, plen, out, cap, out_len) != 0)
        return -1;
    hs->next_pn[space] = pn + 1;
    {
        if (ack_eliciting || in_flight) {
            in_flight = 1;
            QuicSentRec *rec = quic_sent_rec_alloc();
            if (rec) {
                rec->space = space;
                rec->level = level;
                rec->len = plen;
                if (plen && plen <= QUIC_SENT_PAYLOAD_MAX &&
                    g_quic_pools_state == 1) {
                    rec->payload = mf_slab_alloc(&g_quic_sent_payload_slab);
                    rec->payload_pooled = rec->payload != NULL;
                }
                if (!rec->payload)
                    rec->payload = malloc(plen ? plen : 1);
                if (!rec->payload) { quic_sent_rec_free(rec); rec = NULL; }
                else if (plen) memcpy(rec->payload, payload, plen);
            }
            if (quic_recovery_on_packet_sent(&hs->recovery, space, pn,
                                             now_us(), *out_len,
                                             ack_eliciting, in_flight,
                                             (uint64_t)(uintptr_t)rec) != 0)
                quic_sent_rec_free(rec);
        }
    }
    return 1;
}

static size_t quic_hs_initial_plen(const QuicHs *hs) {
    uint8_t tmp[2048];
    size_t plen = 0;
    if (hs->ack[0].ack_needed && hs->ack[0].nranges > 0) {
        int an = quic_ack_build_frame(&hs->ack[0], tmp, sizeof(tmp));
        if (an > 0) plen += (size_t)an;
    }
    if (hs->crypto_retx_head[MF_QUIC_ENC_INITIAL]) {
        const QuicCryptoRetx *cr = hs->crypto_retx_head[MF_QUIC_ENC_INITIAL];
        size_t chunk = cr->len;
        int cn;
        if (chunk > 1250) chunk = 1250;
        cn = quic_frame_encode_crypto(tmp, sizeof(tmp), cr->offset,
                                      cr->data, chunk);
        if (cn > 0) plen += (size_t)cn;
    } else if (hs->tx[MF_QUIC_ENC_INITIAL].len > 0) {
        size_t chunk = hs->tx[MF_QUIC_ENC_INITIAL].len;
        int cn;
        if (chunk > 1250) chunk = 1250;
        cn = quic_frame_encode_crypto(tmp, sizeof(tmp),
                                      hs->tx_off[MF_QUIC_ENC_INITIAL],
                                      (const uint8_t *)hs->tx[MF_QUIC_ENC_INITIAL].data,
                                      chunk);
        if (cn > 0) plen += (size_t)cn;
    }
    if (hs->pending_ping[0]) plen += 1;
    return plen;
}

#ifdef __linux__
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#define QUIC_TX_BURST_MAX 64
#define QUIC_GSO_BUF_MAX 65000u
static int g_quic_gso_disabled;
static pthread_mutex_t g_quic_gso_lock = PTHREAD_MUTEX_INITIALIZER;

/* Send one batch of equal-sized QUIC packets, using UDP GSO on Linux so the
 * kernel segments them in one sendmsg. The last segment may be shorter. */
static void quic_send_gso_batch(int fd, const struct sockaddr_storage *peer,
                                socklen_t peer_len, const uint8_t *buf,
                                size_t seg_size, size_t count,
                                size_t total_len) {
    if (count == 0 || total_len == 0) return;
    if (count == 1) {
        quic_send_to(fd, peer, peer_len, buf, total_len);
        return;
    }
    if (!g_quic_gso_disabled && seg_size > 0 && seg_size <= 65535) {
        struct iovec iov;
        char cbuf[CMSG_SPACE(sizeof(uint16_t))];
        struct msghdr msg;
        struct cmsghdr *cm;
        uint16_t seg = (uint16_t)seg_size;
        ssize_t r;
        iov.iov_base = (void *)buf;
        iov.iov_len = total_len;
        memset(&msg, 0, sizeof(msg));
        memset(cbuf, 0, sizeof(cbuf));
        msg.msg_name = (void *)peer;
        msg.msg_namelen = peer_len;
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_UDP;
        cm->cmsg_type = UDP_SEGMENT;
        cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
        memcpy(CMSG_DATA(cm), &seg, sizeof(seg));
        do {
            r = sendmsg(fd, &msg, MSG_DONTWAIT);
        } while (r < 0 && errno == EINTR);
        if (r == (ssize_t)total_len) return;
        if (r < 0 && errno != EAGAIN && errno != ENOBUFS) {
            if (!g_quic_gso_disabled) {
                pthread_mutex_lock(&g_quic_gso_lock);
                g_quic_gso_disabled = 1;
                pthread_mutex_unlock(&g_quic_gso_lock);
            }
        }
    }
    /* Fallback: send each datagram separately. */
    {
        size_t off = 0, i;
        for (i = 0; i < count && off < total_len; i++) {
            size_t l = (i + 1 < count) ? seg_size : total_len - off;
            if (l > total_len - off) l = total_len - off;
            if (l == 0) break;
            quic_send_to(fd, peer, peer_len, buf + off, l);
            off += l;
        }
    }
}
#else
#define QUIC_TX_BURST_MAX 8
#endif

/* Send pending Initial/Handshake/1-RTT packets. Initial and Handshake are
 * emitted as separate datagrams; 1-RTT packets are built repeatedly until
 * all queued STREAM frames/ACKs are sent (bounded per flush). */
static void quic_hs_flush(int li, QuicUdpConn *c, QuicHs *hs) {
    uint8_t pkt[1800];
    size_t plen = 0;

    if (!hs || hs->failed || hs->h3_error || !c->address_validated) return;

    if (hs->have_write[MF_QUIC_ENC_INITIAL]) {
        size_t payload_len = quic_hs_initial_plen(hs);
        if (payload_len > 0) {
            const int pn_len = 2;
            size_t pad = 0, hdr_len = 0;
            uint8_t hdr[64];
            int it, r;
            for (it = 0; it < 8; it++) {
                uint64_t length = (uint64_t)(pn_len + payload_len + pad + 16);
                int hl = quic_header_build_long(hdr, sizeof(hdr), QUIC_PKT_INITIAL,
                                                QUIC_VERSION_V1, hs->peer_scid,
                                                hs->peer_scid_len, c->scid,
                                                c->scid_len, NULL, 0, length, pn_len);
                size_t tot;
                if (hl < 0) { hdr_len = 0; break; }
                hdr_len = (size_t)hl;
                tot = hdr_len + (size_t)pn_len + payload_len + pad + 16;
                if (tot < 1200) { pad += 1200 - tot; continue; }
                if (tot > 1200 && pad >= tot - 1200) {
                    pad -= tot - 1200;
                    continue;
                }
                break;
            }
            if (hdr_len > 0) {
                r = quic_hs_build_packet(c, hs, MF_QUIC_ENC_INITIAL, 0, pad,
                                         pkt, sizeof(pkt), &plen);
                if (r == 1 && plen > 0 && quic_aa_can_send(&c->aa, plen)) {
                    quic_send_to(quic_listeners[li].fd, &c->peer, c->peer_len,
                                 pkt, plen);
                    quic_aa_on_sent(&c->aa, plen);
                    hs->ack[0].ack_needed = 0;
                }
            }
        }
    }
    if (hs->have_write[MF_QUIC_ENC_HANDSHAKE]) {
        int r = quic_hs_build_packet(c, hs, MF_QUIC_ENC_HANDSHAKE, 1, 0,
                                     pkt, sizeof(pkt), &plen);
        if (r == 1 && plen > 0 && quic_aa_can_send(&c->aa, plen)) {
            quic_send_to(quic_listeners[li].fd, &c->peer, c->peer_len, pkt, plen);
            quic_aa_on_sent(&c->aa, plen);
            hs->ack[1].ack_needed = 0;
        }
    }
    if (hs->done && hs->have_write[MF_QUIC_ENC_APPDATA]) {
        int n;
        if (!hs->cids_issued) {
            hs->cids_issued = 1;
            quic_issue_cids(c, hs);
        }
        /* Bound the burst per flush so the peer's UDP receive buffer and our
         * sent-packet tracking table are not overwhelmed before ACKs arrive. */
#ifdef __linux__
        {
            uint8_t gso_buf[QUIC_GSO_BUF_MAX];
            uint8_t pkt[1800];
            size_t gso_used = 0, gso_seg = 0, gso_count = 0;
            int lfd = quic_listeners[li].fd;
            for (n = 0; n < QUIC_TX_BURST_MAX; n++) {
                int h3_pending = 0;
                int r;
                size_t plen_n = 0;
                if (hs->recovery.sent_count + 2 >= QUIC_REC_MAX_SENT)
                    break; /* wait for ACKs before sending more tracked packets */
                if (!quic_recovery_can_send(&hs->recovery, 1200))
                    break; /* congestion window full: wait for ACKs */
                if (hs->h3 && !hs->h3_error) {
                    /* Only read more body from disk when the tx queue has room;
                     * otherwise a flow-control-blocked stream would accumulate
                     * queued bytes up to the tx cap. */
                    if (hs->tx_bytes < 32768) {
                        int pr = h3_conn_pump(hs->h3, 16384);
                        if (pr < 0) {
                            hs->h3_error = h3_conn_error(hs->h3);
                            break;
                        }
                    }
                    h3_pending = h3_conn_has_pending(hs->h3);
                }
                r = quic_hs_build_packet(c, hs, MF_QUIC_ENC_APPDATA, 2, 0,
                                         pkt, sizeof(pkt), &plen_n);
                if (r != 1 || plen_n == 0) break;
                if (!quic_aa_can_send(&c->aa, plen_n)) break;
                quic_aa_on_sent(&c->aa, plen_n);
                hs->ack[2].ack_needed = 0;
                if (hs->app_keys_ready) {
                    uint64_t now_u = now_us();
                    hs->app_tx_packets++;
                    if (hs->app_tx_packets >= QUIC_KEY_UPDATE_PACKET_INTERVAL &&
                        hs->write_phase_acked && hs->done &&
                        now_u - hs->app_last_update_us >= 1000000ull &&
                        !hs->failed && !hs->h3_error)
                        (void)quic_hs_advance_app_keys(hs);
                }
                /* Queue into a contiguous GSO batch: all segments except the
                 * final one must have the first packet's size. */
                if (gso_count == 0) {
                    memcpy(gso_buf, pkt, plen_n);
                    gso_seg = plen_n;
                    gso_used = plen_n;
                    gso_count = 1;
                } else if (gso_count < 64 && plen_n <= gso_seg &&
                           gso_used + plen_n <= sizeof(gso_buf)) {
                    memcpy(gso_buf + gso_used, pkt, plen_n);
                    gso_used += plen_n;
                    gso_count++;
                    if (plen_n < gso_seg) {
                        quic_send_gso_batch(lfd, &c->peer, c->peer_len,
                                            gso_buf, gso_seg, gso_count,
                                            gso_used);
                        gso_used = gso_seg = gso_count = 0;
                    }
                } else {
                    quic_send_gso_batch(lfd, &c->peer, c->peer_len,
                                        gso_buf, gso_seg, gso_count, gso_used);
                    memcpy(gso_buf, pkt, plen_n);
                    gso_seg = plen_n;
                    gso_used = plen_n;
                    gso_count = 1;
                }
                if (!hs->tx_head && !hs->dg_head && !hs->send_handshake_done &&
                    hs->tx[MF_QUIC_ENC_APPDATA].len == 0 && hs->ctrl.len == 0 &&
                    !h3_pending)
                    break;
            }
            if (gso_count > 0)
                quic_send_gso_batch(lfd, &c->peer, c->peer_len, gso_buf,
                                    gso_seg, gso_count, gso_used);
        }
#else
        for (n = 0; n < QUIC_TX_BURST_MAX; n++) {
            int h3_pending = 0;
            int r;
            if (hs->recovery.sent_count + 2 >= QUIC_REC_MAX_SENT)
                break;
            if (!quic_recovery_can_send(&hs->recovery, 1200))
                break;
            if (hs->h3 && !hs->h3_error) {
                if (hs->tx_bytes < 32768) {
                    int pr = h3_conn_pump(hs->h3, 16384);
                    if (pr < 0) {
                        hs->h3_error = h3_conn_error(hs->h3);
                        break;
                    }
                }
                h3_pending = h3_conn_has_pending(hs->h3);
            }
            r = quic_hs_build_packet(c, hs, MF_QUIC_ENC_APPDATA, 2, 0,
                                     pkt, sizeof(pkt), &plen);
            if (r != 1 || plen == 0) break;
            if (!quic_aa_can_send(&c->aa, plen)) break;
            quic_send_to(quic_listeners[li].fd, &c->peer, c->peer_len,
                         pkt, plen);
            quic_aa_on_sent(&c->aa, plen);
            hs->ack[2].ack_needed = 0;
            if (!hs->tx_head && !hs->dg_head && !hs->send_handshake_done &&
                hs->tx[MF_QUIC_ENC_APPDATA].len == 0 && hs->ctrl.len == 0 &&
                !h3_pending)
                break;
        }
#endif
    }
}

static QuicUdpConn *quic_udp_find_scid(const uint8_t *cid, size_t len) {
    unsigned i, k;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        if (!c->in_use) continue;
        if (!c->scid_retired && c->scid_len == len &&
            memcmp(c->scid, cid, len) == 0)
            return c;
        for (k = 0; k < MF_QUIC_MAX_ISSUED_CIDS; k++) {
            QuicIssuedCid *e = &c->cids[k];
            if (e->used && e->cid_len == len &&
                memcmp(e->cid, cid, len) == 0)
                return c;
        }
    }
    return NULL;
}

static void quic_udp_send_close_frame(int li, QuicUdpConn *c, QuicHs *hs,
                                      int is_app, uint64_t code) {
    uint8_t payload[64], hdr[32], out[128];
    size_t plen, hdr_len, out_len = 0;
    uint64_t pn = hs->next_pn[2];
    const int pn_len = 2;
    int n, hl;
    if (!hs || !hs->have_write[MF_QUIC_ENC_APPDATA]) return;
    if (is_app) {
        n = quic_frame_encode_connection_close_app(payload, sizeof(payload),
                                                   code, NULL, 0);
    } else {
        n = quic_frame_encode_connection_close(payload, sizeof(payload), code,
                                               0, NULL, 0);
    }
    if (n <= 0) return;
    plen = (size_t)n;
    hl = quic_header_build_short(hdr, sizeof(hdr), hs->peer_scid,
                                 hs->peer_scid_len, pn_len);
    if (hl < 0) return;
    hdr_len = (size_t)hl;
    if (hs->app_keys_ready && hs->app_phase) hdr[0] |= 0x04;
    if (quic_pn_encode(hdr + hdr_len, sizeof(hdr) - hdr_len, pn, pn_len) != pn_len)
        return;
    if (quic_packet_protect(&hs->write_keys[MF_QUIC_ENC_APPDATA], 0, pn,
                            pn_len, hdr, hdr_len + (size_t)pn_len,
                            (int)hdr_len, payload, plen, out, sizeof(out),
                            &out_len) != 0)
        return;
    quic_send_to(quic_listeners[li].fd, &c->peer, c->peer_len, out, out_len);
    hs->next_pn[2] = pn + 1;
}

static void quic_h3_send_close(int li, QuicUdpConn *c, QuicHs *hs,
                               uint64_t code) {
    quic_udp_send_close_frame(li, c, hs, 1, code);
}

/* Begin graceful QUIC/HTTP/3 shutdown: advertise GOAWAY with the highest
 * request stream received, keep draining existing requests, then send
 * CONNECTION_CLOSE once drained (or at the deadline). */
static void quic_udp_begin_shutdown(uint64_t deadline) {
    unsigned i;
    quic_shutdown_active = 1;
    quic_shutdown_deadline = deadline;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        QuicHs *hs;
        if (!c->in_use) continue;
        hs = c->hs;
        if (!hs) continue;
        hs->draining = 1;
        hs->drain_deadline = deadline;
        if (hs->h3 && hs->h3_started && !hs->h3_error &&
            !h3_conn_goaway_sent(hs->h3)) {
            uint64_t last = h3_conn_last_request_stream(hs->h3);
            uint64_t rc = h3_conn_send_goaway(hs->h3, last);
            if (rc) hs->h3_error = rc;
        }
        if (!hs->failed && !hs->h3_error) {
            (void)quic_h3_reqs_pump(hs);
            quic_hs_flush((int)i, c, hs);
        }
    }
    quic_udp_drain_shutdown(now_ms());
}

static unsigned quic_udp_shutdown_pending(void) {
    unsigned i, n = 0;
    if (!quic_shutdown_active) return 0;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++)
        if (quic_udp_conns[i].in_use) n++;
    return n;
}

static int quic_hs_drain_done(const QuicHs *hs) {
    if (!hs) return 1;
    if (hs->failed || hs->h3_error) return 1;
    if (hs->h3) {
        if (h3_conn_has_pending(hs->h3)) return 0;
        if (h3_conn_active_requests(hs->h3) > 0) return 0;
    }
    if (hs->h3_reqs) return 0;
    if (hs->tx_head || hs->tx_bytes || hs->ctrl.len || hs->dg_head)
        return 0;
    if (hs->tx[MF_QUIC_ENC_APPDATA].len) return 0;
    return 1;
}

static void quic_udp_drain_shutdown(uint64_t now) {
    unsigned i;
    if (!quic_shutdown_active) return;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        QuicHs *hs;
        if (!c->in_use) continue;
        hs = c->hs;
        if (!hs) {
            c->in_use = 0;
            continue;
        }
        if (!hs->draining) {
            hs->draining = 1;
            hs->drain_deadline = quic_shutdown_deadline;
        }
        if (hs->h3 && hs->h3_started && !hs->h3_error &&
            !h3_conn_goaway_sent(hs->h3)) {
            uint64_t rc = h3_conn_send_goaway(
                hs->h3, h3_conn_last_request_stream(hs->h3));
            if (rc) hs->h3_error = rc;
        }
        if (!hs->failed && !hs->h3_error && !hs->conn_error) {
            (void)quic_h3_reqs_pump(hs);
            quic_hs_flush((int)i, c, hs);
        }
        if (hs->failed || hs->h3_error || hs->conn_error ||
            quic_hs_drain_done(hs) ||
            (hs->drain_deadline && now >= hs->drain_deadline)) {
            if (c->address_validated && !hs->failed) {
                if (hs->conn_error)
                    quic_udp_send_close_frame((int)i, c, hs, 0,
                                              hs->conn_error);
                else if (hs->h3_error)
                    quic_udp_send_close_frame((int)i, c, hs, 1,
                                              hs->h3_error);
                else
                    quic_udp_send_close_frame((int)i, c, hs, 0, 0);
            }
            quic_hs_free(hs);
            c->hs = NULL;
            c->in_use = 0;
        }
    }
}

static void quic_udp_shutdown(void) {
    unsigned i;
    quic_shutdown_active = 1;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        if (!c->in_use) continue;
        if (c->hs) {
            if (c->address_validated && !c->hs->failed && !c->hs->h3_error)
                quic_udp_send_close_frame((int)i, c, c->hs, 0, 0);
            quic_hs_free(c->hs);
            c->hs = NULL;
        }
        c->in_use = 0;
    }
    quic_shutdown_active = 0;
}

static void quic_h3_hs_flush_owned(QuicHs *hs) {
    QuicUdpConn *c;
    int li, pass;
    if (!hs) return;
    c = hs->h3ctx.c;
    li = hs->h3ctx.li;
    if (!c || c->hs != hs) return;
    for (pass = 0; pass < 2; pass++) {
        int prog;
        if (hs->failed || hs->h3_error || hs->conn_error) break;
        prog = quic_h3_reqs_pump(hs);
        if (hs->failed || hs->h3_error || hs->conn_error) break;
        quic_hs_flush(li, c, hs);
        if (!prog) break;
        if (hs->failed || hs->h3_error || hs->conn_error) break;
    }
    if (hs->failed) {
        quic_hs_free(hs);
        c->hs = NULL;
        return;
    }
    if (hs->conn_error) {
        quic_udp_send_close_frame(li, c, hs, 0, hs->conn_error);
        quic_hs_free(hs);
        c->hs = NULL;
        return;
    }
    if (hs->h3_error) {
        quic_h3_send_close(li, c, hs, hs->h3_error);
        quic_hs_free(hs);
        c->hs = NULL;
    }
}

static void quic_hs_after_rx(int li, QuicUdpConn *c, int new_crypto) {
    if (!c->hs) return;
    if (c->hs->conn_error) {
        quic_udp_send_close_frame(li, c, c->hs, 0, c->hs->conn_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs->failed) {
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs->h3_error) {
        quic_h3_send_close(li, c, c->hs, c->hs->h3_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (new_crypto || !c->hs->done) quic_hs_drive(c->hs);
    if (!c->hs) return;
    if (c->hs->conn_error) {
        quic_udp_send_close_frame(li, c, c->hs, 0, c->hs->conn_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs->h3_error) {
        quic_h3_send_close(li, c, c->hs, c->hs->h3_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs->failed) {
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs && c->hs->h3_reqs) quic_h3_reqs_pump(c->hs);
    if (c->hs && c->hs->h3_error) {
        quic_h3_send_close(li, c, c->hs, c->hs->h3_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs && c->hs->failed) {
        quic_hs_free(c->hs);
        c->hs = NULL;
        return;
    }
    if (c->hs) quic_hs_flush(li, c, c->hs);
    if (c->hs && c->hs->conn_error) {
        quic_udp_send_close_frame(li, c, c->hs, 0, c->hs->conn_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
    } else if (c->hs && c->hs->h3_error) {
        quic_h3_send_close(li, c, c->hs, c->hs->h3_error);
        quic_hs_free(c->hs);
        c->hs = NULL;
    }
}

static void quic_handle_datagram(int li, const uint8_t *buf, size_t len,
                                 const struct sockaddr_storage *src,
                                 socklen_t srclen) {
    QuicHeader h;
    uint64_t now = now_ms();
    uint64_t idle_ms = (uint64_t)(cfg.sites[quic_listeners[li].first_site].quic_idle_timeout
                                      ? cfg.sites[quic_listeners[li].first_site].quic_idle_timeout
                                      : 30u) * 1000ull;
    int lfd = quic_listeners[li].fd;
    QuicUdpConn *c = NULL;
    unsigned i;

    if (len == 0) return;

    /* Short header (1-RTT) on an established connection. */
    if ((buf[0] & 0x80) == 0) {
        if (len < 1 + MF_QUIC_SCID_LEN) return;
        c = quic_udp_find_scid(buf + 1, MF_QUIC_SCID_LEN);
        if (!c) {
            if (!quic_shutdown_active)
                (void)quic_send_stateless_reset(li, src, srclen, buf + 1,
                                                MF_QUIC_SCID_LEN, len);
            return;
        }
        if (!c->address_validated || !c->hs) return;
        if (!quic_peer_equal(&c->peer, src)) return;
        c->last_ms = now;
        quic_aa_on_received(&c->aa, len);
        quic_hs_process_datagram(c->hs, c, buf, len);
        quic_hs_after_rx(li, c, 1);
        return;
    }

    if (quic_header_parse(buf, len, 0, &h) != 0) return;
    if (!h.is_long || h.version == 0) return;

    if (h.version != QUIC_VERSION_V1) {
        /* Unsupported version: Version Negotiation listing v1. */
        uint8_t out[128], sscid[8];
        size_t vn;
        if (mf_random_bytes(sscid, sizeof(sscid)) != 0) memset(sscid, 0x51, sizeof(sscid));
        vn = quic_build_vn(out, sizeof(out), h.scid, h.scid_len, sscid, sizeof(sscid));
        if (vn == 0 || vn > len * 3) return;
        quic_send_to(lfd, src, srclen, out, vn);
        return;
    }
    if (h.packet_type == QUIC_PKT_0RTT) {
        QuicUdpConn *qc = NULL;
        if (quic_shutdown_active) return;
        for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
            QuicUdpConn *k = &quic_udp_conns[i];
            if (k->in_use && k->scid_len == h.dcid_len &&
                (h.dcid_len == 0 ||
                 memcmp(k->scid, h.dcid, h.dcid_len) == 0)) {
                qc = k;
                break;
            }
        }
        if (!qc || !qc->hs || !qc->address_validated ||
            !quic_peer_equal(&qc->peer, src))
            return;
        qc->last_ms = now;
        quic_aa_on_received(&qc->aa, len);
        quic_hs_process_datagram(qc->hs, qc, buf, len);
        quic_hs_after_rx(li, qc, 1);
        return;
    }
    if (h.packet_type != QUIC_PKT_INITIAL && h.packet_type != QUIC_PKT_HANDSHAKE)
        return;

    /* Existing connection by server-chosen SCID (client's post-Retry DCID)
     * or by the original client-chosen DCID (retransmitted Initial). */
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *k = &quic_udp_conns[i];
        if (!k->in_use) continue;
        if (k->scid_len == h.dcid_len &&
            (h.dcid_len == 0 || memcmp(k->scid, h.dcid, h.dcid_len) == 0)) {
            c = k;
            break;
        }
        if (k->odcid_len == h.dcid_len && h.dcid_len > 0 &&
            memcmp(k->odcid, h.dcid, h.dcid_len) == 0) {
            c = k;
            break;
        }
    }
    if (c && !quic_peer_equal(&c->peer, src)) {
        /* disable_active_migration is advertised: packets from a different
         * address are rejected (no active migration; NAT rebinding requires
         * a new connection/Retry validation). */
        return;
    }

    if (h.packet_type == QUIC_PKT_HANDSHAKE) {
        if (!c || !c->address_validated || !c->hs) return;
        c->last_ms = now;
        quic_aa_on_received(&c->aa, len);
        quic_hs_process_datagram(c->hs, c, buf, len);
        quic_hs_after_rx(li, c, 1);
        return;
    }

    /* Initial packet. RFC 9000 §14.1: servers MUST discard Initial packets in
     * UDP datagrams smaller than the 1200-byte minimum. */
    if (len < 1200) return;

    if (c) {
        c->last_ms = now;
        quic_aa_on_received(&c->aa, len);
        if (!c->address_validated && h.token_len == MF_QUIC_TOKEN_LEN &&
            quic_check_token(h.token, h.token_len, h.dcid, h.dcid_len,
                             src, now, MF_QUIC_RETRY_MAX_AGE_MS)) {
            c->address_validated = 1;
            c->aa.address_validated = 1;
        }
    } else {
        if (quic_shutdown_active) return;
        c = quic_udp_alloc(now, idle_ms);
        if (!c) return;
        if (mf_random_bytes(c->scid, MF_QUIC_SCID_LEN) != 0)
            memset(c->scid, 0x53, MF_QUIC_SCID_LEN);
        c->scid_len = MF_QUIC_SCID_LEN;
        if (h.dcid_len > 0 && h.dcid_len <= sizeof(c->odcid)) {
            memcpy(c->odcid, h.dcid, h.dcid_len);
            c->odcid_len = h.dcid_len;
        }
        c->peer = *src;
        c->peer_len = srclen;
        c->in_use = 1;
        c->address_validated = 0;
        quic_aa_init(&c->aa);
        quic_aa_on_received(&c->aa, len);
    }

    if (c->address_validated) {
        if (!c->hs) {
            if (!quic_hs_create(li, c, &h)) return; /* backend lacks QUIC TLS */
        }
        quic_hs_process_datagram(c->hs, c, buf, len);
        quic_hs_after_rx(li, c, 1);
        return;
    }

    /* Unvalidated (or wrong/absent token): send Retry if the 3x
     * anti-amplification budget allows it. */
    {
        uint8_t out[256], tok[MF_QUIC_TOKEN_LEN], tag[32];
        uint8_t pseudo[1 + 20 + 256];
        size_t off = 0, tag_len = 0, plen = 0;
        if (h.scid_len > 20) return;
        quic_make_token(tok, c->scid, c->scid_len, &c->peer, now);
        out[off++] = 0xf0;              /* long, Retry, unused */
        out[off++] = 0; out[off++] = 0; out[off++] = 0; out[off++] = QUIC_VERSION_V1;
        out[off++] = (uint8_t)h.scid_len;
        memcpy(out + off, h.scid, h.scid_len); off += h.scid_len;
        out[off++] = (uint8_t)c->scid_len;
        memcpy(out + off, c->scid, c->scid_len); off += c->scid_len;
        memcpy(out + off, tok, sizeof(tok)); off += sizeof(tok);
        /* RFC 9001 §5.8 pseudo-packet = ODCID len || ODCID || Retry w/o tag,
         * where ODCID is the destination CID of the client's first Initial. */
        pseudo[plen++] = (uint8_t)c->odcid_len;
        memcpy(pseudo + plen, c->odcid, c->odcid_len); plen += c->odcid_len;
        memcpy(pseudo + plen, out, off); plen += off;
        if (quic_tls_aead_seal(QUIC_AEAD_AES128GCM, quic_retry_key, 16,
                               quic_retry_nonce, 12,
                               pseudo, plen, (const uint8_t *)"", 0,
                               tag, &tag_len) != 0)
            return;
        if (tag_len != 16) return;
        memcpy(out + off, tag, 16); off += 16;
        if (!quic_aa_can_send(&c->aa, off)) return;
        quic_send_to(lfd, &c->peer, c->peer_len, out, off);
        quic_aa_on_sent(&c->aa, off);
    }
}

static void quic_handle_datagrams(int li) {
    uint8_t buf[2048];
    for (;;) {
        struct sockaddr_storage src;
        socklen_t srclen = sizeof(src);
        ssize_t n;
        memset(&src, 0, sizeof(src));
        n = recvfrom(quic_listeners[li].fd, buf, sizeof(buf), 0,
                     (struct sockaddr *)&src, &srclen);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n > 0)
            quic_handle_datagram(li, buf, (size_t)n, &src, srclen);
    }
}

static int quic_udp_next_timeout_ms(void) {
    uint64_t now = now_us();
    uint64_t best = 0;
    unsigned i;
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        QuicHs *hs;
        uint64_t lt, pt;
        if (!c->in_use || !c->hs) continue;
        hs = c->hs;
        if (hs->failed || hs->h3_error) return 0;
        lt = quic_recovery_loss_time(&hs->recovery);
        if (lt && (best == 0 || lt < best)) best = lt;
        pt = quic_recovery_pto_time(&hs->recovery, NULL);
        if (pt && (best == 0 || pt < best)) best = pt;
    }
    if (!best) return -1;
    if (best <= now) return 0;
    {
        uint64_t ms = (best - now + 999) / 1000;
        return ms > 60000 ? 60000 : (int)ms;
    }
}

static void quic_udp_handle_timers(void) {
    unsigned i;
    uint64_t now = now_us();
    for (i = 0; i < MF_QUIC_UDP_MAX_CONNS; i++) {
        QuicUdpConn *c = &quic_udp_conns[i];
        QuicHs *hs;
        uint64_t lt, pt;
        int space = 0, acted = 0;
        if (!c->in_use || !c->hs) continue;
        hs = c->hs;
        if (hs->failed) {
            quic_hs_free(hs);
            c->hs = NULL;
            continue;
        }
        if (hs->conn_error) {
            quic_udp_send_close_frame((int)i, c, hs, 0, hs->conn_error);
            quic_hs_free(hs);
            c->hs = NULL;
            continue;
        }
        if (hs->h3_error) {
            quic_h3_send_close((int)i, c, hs, hs->h3_error);
            quic_hs_free(hs);
            c->hs = NULL;
            continue;
        }
        if (hs->h3_reqs) {
            quic_h3_reqs_tick(hs, now_ms());
            if (quic_h3_reqs_pump(hs)) acted = 1;
            if (hs->h3_error) {
                quic_h3_send_close((int)i, c, hs, hs->h3_error);
                quic_hs_free(hs);
                c->hs = NULL;
                continue;
            }
            if (hs->failed) {
                quic_hs_free(hs);
                c->hs = NULL;
                continue;
            }
        }
        lt = quic_recovery_loss_time(&hs->recovery);
        if (lt && lt <= now) {
            quic_recovery_detect_lost(&hs->recovery, now);
            acted = 1;
        }
        pt = quic_recovery_pto_time(&hs->recovery, &space);
        if (pt && pt <= now) {
            quic_recovery_on_pto(&hs->recovery, space, now);
            if (space >= 0 && space < 3) hs->pending_ping[space] = 1;
            acted = 1;
        }
        if (!acted) continue;
        quic_hs_flush((int)i, c, hs);
        if (hs->h3_error) {
            quic_h3_send_close((int)i, c, hs, hs->h3_error);
            quic_hs_free(hs);
            c->hs = NULL;
        } else if (hs->failed) {
            quic_hs_free(hs);
            c->hs = NULL;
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
        int fd;
        memset(&addr, 0, sizeof(addr));
        fd = accept4(listen_fd, (struct sockaddr *)&addr, &len,
                     SOCK_NONBLOCK | SOCK_CLOEXEC);
        Conn *c;
        int one = 1;
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            if ((errno == EMFILE || errno == ENFILE) && spare_fd >= 0) {
                /* Standard reserve-fd trick (as in nginx): release the spare
                 * descriptor, accept and immediately close one connection so
                 * the level-triggered listener cannot spin at 100% CPU, then
                 * re-open the reserve. */
                int e = errno;
                int tmp;
                close(spare_fd);
                spare_fd = -1;
                tmp = accept4(listen_fd, NULL, NULL,
                              SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (tmp >= 0) close(tmp);
                spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
                {
                    static uint64_t last_log;
                    uint64_t now = now_ms();
                    if (!last_log || now - last_log >= 1000) {
                        last_log = now;
                        mf_log(MF_LOG_ERROR,
                               "accept: %s (file descriptor limit reached)",
                               strerror(e));
                    }
                }
                break; /* epoll re-fires only while the accept queue has work */
            }
            break; /* EAGAIN, EMFILE (no reserve), ENFILE, ENOBUFS */
        }
        if (active_conns >= ln->max_conns) {
            close(fd);
            continue;
        }
        c = conn_alloc();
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
        (void)one;
        addr_to_str((struct sockaddr_storage *)&addr, c->client, sizeof(c->client));
        memcpy(c->local_addr, ln->local_addr, sizeof(c->local_addr));
        /* Site resolution is finalized after the TLS handshake (SNI) and
         * Host header; start on the listener's default site. */
        {
            unsigned initial = ln->tls ? ln->default_site : ln->first_site;
            c->site = &cfg.sites[initial];
            c->cache = &caches[initial];
        }
        c->is_h2 = 0;
        c->h2s = NULL;
        if (ln->tls) {
            if (!tls_ctx) {
                conn_free(c);
                close(fd);
                continue;
            }
            c->tls = mf_tls_conn_create(tls_ctx, fd, ln->site_mask,
                                        (int)ln->default_site);
            if (!c->tls) {
                conn_free(c);
                close(fd);
                continue;
            }
        }
        c->ctl_slot = mf_conn_add((uint32_t)fd,
                                  (unsigned)(c->site - cfg.sites), now_ms());
        if (c->ctl_slot != UINT32_MAX) mf_conn_set_client(c->ctl_slot, c->client);
        active_conns++;
        dl_set(c, now_ms() + (uint64_t)c->site->header_timeout * 1000u);
        {
            struct epoll_event aev;
            aev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
            aev.data.ptr = c;
            if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &aev)) {
                conn_close(c);
                continue;
            }
            c->ep_ctl_done = 1;
            c->ep_events = aev.events;
        }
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
        if (r == BEV_RECONNECT) {
            c->be_fd = backend_fd(c->backend);
            c->be_ep_done = 0;
            backend_update(c);
            return;
        }
        if (r < 0) { send_error(c, backend_status(c->backend)); return; }
    }
    if (evts & (EPOLLIN | EPOLLERR | EPOLLHUP)) {
        r = backend_event(c->backend, BEV_READ);
        if (r == 1) { handle_backend_done(c); return; }
        if (r == BEV_RECONNECT) {
            c->be_fd = backend_fd(c->backend);
            c->be_ep_done = 0;
            backend_update(c);
            return;
        }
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

static void worker_loop(void);

static int parse_ops_id(const char *text, unsigned long *out) {
    char *end;
    unsigned long v;
    if (!text || !text[0]) return -1;
    errno = 0;
    v = strtoul(text, &end, 10);
    if (errno || end == text || *end) return -1;
    *out = v;
    return 0;
}

#ifdef MF_STATIC_NSS
/* Static glibc cannot load NSS service modules; its getpwnam/getgrnam/
 * initgroups may crash in a fully static binary. Resolve local accounts
 * directly from /etc/passwd and /etc/group in that build. */
static int static_lookup_passwd(const char *name, unsigned long *uid,
                                unsigned long *gid) {
    FILE *f;
    char line[4096];
    int found = 0;
    if (!name || !name[0] || !uid || !gid) return 0;
    f = fopen("/etc/passwd", "r");
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        char *fields[7];
        char *save = NULL, *p;
        int nf = 0;
        char *e;
        unsigned long u, g;
        p = strtok_r(line, ":", &save);
        while (p && nf < 7) {
            fields[nf++] = p;
            p = strtok_r(NULL, ":", &save);
        }
        if (nf < 4 || strcmp(fields[0], name) != 0) continue;
        errno = 0;
        u = strtoul(fields[2], &e, 10);
        if (errno || e == fields[2] || *e) continue;
        errno = 0;
        g = strtoul(fields[3], &e, 10);
        if (errno || e == fields[3] || *e) continue;
        *uid = u;
        *gid = g;
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

static int static_lookup_group(const char *name, unsigned long *gid) {
    FILE *f;
    char line[4096];
    int found = 0;
    if (!name || !name[0] || !gid) return 0;
    f = fopen("/etc/group", "r");
    if (!f) return 0;
    while (fgets(line, sizeof(line), f)) {
        char *fields[4];
        char *save = NULL, *p, *e;
        int nf = 0;
        unsigned long g;
        p = strtok_r(line, ":", &save);
        while (p && nf < 4) {
            fields[nf++] = p;
            p = strtok_r(NULL, ":", &save);
        }
        if (nf < 3 || strcmp(fields[0], name) != 0) continue;
        errno = 0;
        g = strtoul(fields[2], &e, 10);
        if (errno || e == fields[2] || *e) continue;
        *gid = g;
        found = 1;
        break;
    }
    fclose(f);
    return found;
}

static int static_initgroups(const char *user, gid_t primary) {
    gid_t glist[128];
    FILE *f;
    size_t ng = 0;
    if (!user || !user[0]) return -1;
    glist[ng++] = primary;
    f = fopen("/etc/group", "r");
    if (f) {
        char line[4096];
        while (fgets(line, sizeof(line), f)) {
            char *fields[4];
            char *save = NULL, *p, *e, *m;
            int nf = 0;
            unsigned long g;
            int member = 0;
            p = strtok_r(line, ":", &save);
            while (p && nf < 4) {
                fields[nf++] = p;
                p = strtok_r(NULL, ":", &save);
            }
            if (nf < 4) continue;
            errno = 0;
            g = strtoul(fields[2], &e, 10);
            if (errno || e == fields[2] || *e) continue;
            for (m = fields[3]; m && *m; ) {
                char *end = strchr(m, ',');
                size_t len = end ? (size_t)(end - m) : strlen(m);
                if (len == strlen(user) && memcmp(m, user, len) == 0) {
                    member = 1;
                    break;
                }
                if (!end) break;
                m = end + 1;
            }
            if (!member) continue;
            {
                size_t i;
                int dup = 0;
                for (i = 0; i < ng; i++)
                    if (glist[i] == (gid_t)g) { dup = 1; break; }
                if (!dup && ng < sizeof(glist) / sizeof(glist[0]))
                    glist[ng++] = (gid_t)g;
            }
        }
        fclose(f);
    }
    return setgroups(ng, glist);
}

static int resolve_ops_user_name(const char *name, unsigned long *uid,
                                 unsigned long *gid) {
    return static_lookup_passwd(name, uid, gid);
}

static int resolve_ops_group_name(const char *name, unsigned long *gid) {
    return static_lookup_group(name, gid);
}

static int worker_initgroups(const char *user, gid_t primary) {
    return static_initgroups(user, primary);
}
#else
static int resolve_ops_user_name(const char *name, unsigned long *uid,
                                 unsigned long *gid) {
    struct passwd *pw = getpwnam(name);
    if (!pw) return 0;
    *uid = (unsigned long)pw->pw_uid;
    *gid = (unsigned long)pw->pw_gid;
    return 1;
}

static int resolve_ops_group_name(const char *name, unsigned long *gid) {
    struct group *gr = getgrnam(name);
    if (!gr) return 0;
    *gid = (unsigned long)gr->gr_gid;
    return 1;
}

static int worker_initgroups(const char *user, gid_t primary) {
    return initgroups(user, primary);
}
#endif

/* Resolve global process-hardening directives before fork: user/group ids,
 * chroot directory, and privilege feasibility. Fails closed with path:line
 * diagnostics during both normal startup and -t/-T config validation. */
static int resolve_ops_config(const Config *c, char *err, size_t elen) {
    unsigned long uid = 0, gid = 0;
    int have_uid = 0, have_gid = 0;
    const char *who = g_cfg_path[0] ? g_cfg_path : "config";

    g_drop_user_set = g_drop_group_set = 0;
    g_drop_uid = g_drop_gid = 0;
    g_drop_user_name[0] = 0;
    g_chroot_dir[0] = 0;
    if (c->run_user[0]) {
        if (resolve_ops_user_name(c->run_user, &uid, &gid)) {
            have_uid = have_gid = 1;
            snprintf(g_drop_user_name, sizeof(g_drop_user_name), "%s",
                     c->run_user);
        } else if (parse_ops_id(c->run_user, &uid) == 0) {
            have_uid = 1;
        } else {
            snprintf(err, elen, "%.100s:%d: user: unknown user '%s'", who,
                     c->run_user_line ? c->run_user_line : 1, c->run_user);
            return -1;
        }
    }
    if (c->run_group[0]) {
        if (resolve_ops_group_name(c->run_group, &gid)) {
            have_gid = 1;
        } else if (parse_ops_id(c->run_group, &gid) == 0) {
            have_gid = 1;
        } else {
            snprintf(err, elen, "%.100s:%d: group: unknown group '%s'", who,
                     c->run_group_line ? c->run_group_line : 1,
                     c->run_group);
            return -1;
        }
    }
    if (geteuid() != 0) {
        if (have_uid && uid != (unsigned long)geteuid()) {
            snprintf(err, elen,
                     "%.100s:%d: user: dropping privileges requires root (uid %lu != %lu)",
                     who, c->run_user_line ? c->run_user_line : 1,
                     (unsigned long)geteuid(), uid);
            return -1;
        }
        if (have_gid && gid != (unsigned long)getegid()) {
            snprintf(err, elen,
                     "%.100s:%d: group: dropping privileges requires root (gid %lu != %lu)",
                     who, c->run_group_line ? c->run_group_line : 1,
                     (unsigned long)getegid(), gid);
            return -1;
        }
    }
    if (have_uid) {
        g_drop_user_set = 1;
        g_drop_uid = uid;
    }
    if (have_gid) {
        g_drop_group_set = 1;
        g_drop_gid = gid;
    }
    if (c->chroot_dir[0]) {
        struct stat st;
        if (geteuid() != 0) {
            snprintf(err, elen, "%.100s:%d: chroot: requires root privileges", who,
                     c->chroot_line ? c->chroot_line : 1);
            return -1;
        }
        if (stat(c->chroot_dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
            snprintf(err, elen, "%.100s:%d: chroot: %.100s: %s", who,
                     c->chroot_line ? c->chroot_line : 1, c->chroot_dir,
                     errno ? strerror(errno) : "not a directory");
            return -1;
        }
        snprintf(g_chroot_dir, sizeof(g_chroot_dir), "%s", c->chroot_dir);
    }
    return 0;
}

/* Applied in each worker after fork (the master keeps supervision rights). */
static void drop_worker_privileges(void) {
    /* Resolve supplementary groups before chroot hides /etc/group. */
    if (geteuid() == 0) {
        if (g_drop_user_set && g_drop_user_name[0]) {
            if (worker_initgroups(g_drop_user_name,
                                  g_drop_group_set ? (gid_t)g_drop_gid : 0) != 0) {
                fprintf(stderr, "minnow: worker initgroups %s: %s\n",
                        g_drop_user_name, strerror(errno));
                _exit(1);
            }
        } else if (g_drop_user_set || g_drop_group_set) {
            if (setgroups(0, NULL) != 0) {
                fprintf(stderr, "minnow: worker setgroups: %s\n",
                        strerror(errno));
                _exit(1);
            }
        }
    }
    if (g_chroot_dir[0]) {
        if (chroot(g_chroot_dir) != 0 || chdir("/") != 0) {
            fprintf(stderr, "minnow: worker chroot %s: %s\n", g_chroot_dir,
                    strerror(errno));
            _exit(1);
        }
    }
    if (geteuid() == 0) {
        if (g_drop_group_set && setgid((gid_t)g_drop_gid) != 0) {
            fprintf(stderr, "minnow: worker setgid %lu: %s\n", g_drop_gid,
                    strerror(errno));
            _exit(1);
        }
        if (g_drop_user_set && setuid((uid_t)g_drop_uid) != 0) {
            fprintf(stderr, "minnow: worker setuid %lu: %s\n", g_drop_uid,
                    strerror(errno));
            _exit(1);
        }
    }
#ifdef __linux__
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

static int write_pid_file(const char *path) {
    char buf[32];
    int fd, len;
    ssize_t n;
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    len = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
    n = write(fd, buf, (size_t)len);
    close(fd);
    return n == len ? 0 : -1;
}

static int cache_global_init(void) {
    unsigned s;
    if (caches) return 0;
    caches = calloc(cfg.site_count, sizeof(Cache));
    if (!caches) {
        fprintf(stderr, "cache allocation failed\n");
        return -1;
    }
    for (s = 0; s < cfg.site_count; s++) {
        if (cache_init(&caches[s], &cfg.sites[s])) {
            fprintf(stderr, "cache allocation failed\n");
            return -1;
        }
    }
    /* Multi-worker startup: preload the docroot into the master's cache so
     * forked workers inherit cached body/header pages copy-on-write. Skip
     * when workers drop uid/gid or chroot (the master must not read files the
     * worker would be unable to access). */
    if (cfg.workers > 1 && !cfg.chroot_dir[0] &&
        !cfg.run_user[0] && !cfg.run_group[0]) {
        for (s = 0; s < cfg.site_count; s++)
            (void)cache_preload(&caches[s], &cfg.sites[s]);
    }
    return 0;
}

static pid_t spawn_worker(void) {
    pid_t master = getpid();
    pid_t pid;
    unsigned li;
    /* Bind a private UDP socket per worker (SO_REUSEPORT) so the kernel's
     * 4-tuple hash pins each QUIC connection to one worker; sharing a single
     * inherited UDP socket would scatter packets/ACKs across workers. */
    for (li = 0; li < quic_listener_count; li++)
        quic_listeners[li].fd = make_quic_listener(&quic_listeners[li].address);
    pid = fork();
    if (pid == 0) {
#ifdef __linux__
        /* If the master disappears, do not linger as an orphaned listener. */
        prctl(PR_SET_PDEATHSIG, SIGTERM);
#endif
        if (getppid() != master) _exit(0);
        worker_loop();
        _exit(0);
    }
    for (li = 0; li < quic_listener_count; li++) {
        if (quic_listeners[li].fd >= 0) close(quic_listeners[li].fd);
        quic_listeners[li].fd = -1;
    }
    return pid;
}

static int run_master(void) {
    pid_t children[MF_CTL_MAX_WORKERS];
    unsigned nchildren = 0, i;
    if (cache_global_init() != 0) return 1;
    /* Bind listening sockets once in the master and share them with every
     * worker (inherited descriptors). Workers register the same fds with
     * EPOLLEXCLUSIVE, and tools that stop a listener by port also find the
     * master. */
    for (i = 0; i < listener_count; i++) {
        listeners[i].fd = make_listener(&listeners[i].address);
        listeners[i].max_conns = cfg.max_connections;
        local_addr_str(listeners[i].fd, listeners[i].local_addr,
                       sizeof(listeners[i].local_addr));
    }
    if (cfg.pid_file[0] && write_pid_file(cfg.pid_file) != 0) {
        fprintf(stderr, "minnow: pid_file %s: %s\n", cfg.pid_file,
                strerror(errno));
        return 1;
    }
    for (i = 0; i < cfg.workers; i++) {
        pid_t pid = spawn_worker();
        if (pid < 0) break;
        children[nchildren++] = pid;
    }
    if (nchildren == 0) {
        fprintf(stderr, "failed to start any worker process\n");
        return 1;
    }
    mf_notify("READY=1\nSTATUS=minnow ready");
    while (!stopping) {
        int status = 0;
        pid_t pid;
        if (mf_log_reopen_requested) {
            mf_log_handle_reopen();
            for (i = 0; i < nchildren; i++) kill(children[i], SIGHUP);
        }
        pid = waitpid(-1, &status, 0);
        if (pid < 0) {
            if (errno == EINTR) continue;
            break;
        }
        mf_ctl_unregister_worker(mf_ctl, pid);
        for (i = 0; i < nchildren; i++) {
            if (children[i] == pid) {
                children[i] = children[--nchildren];
                break;
            }
        }
        if (stopping) break;
        mf_log(MF_LOG_ERROR, "worker %ld exited (status %d); restarting",
               (long)pid, status);
        usleep(100000); /* avoid a tight restart loop on persistent failure */
        {
            pid_t np = spawn_worker();
            if (np > 0) {
                children[nchildren++] = np;
            } else {
                mf_log(MF_LOG_ERROR, "failed to restart worker: %s",
                       strerror(errno));
            }
        }
    }
    /* Forward the stop signal to all workers and wait for a clean exit. */
    mf_notify("STOPPING=1\nSTATUS=minnow stopping");
    for (i = 0; i < nchildren; i++) kill(children[i], SIGTERM);
    {
        unsigned li;
        for (li = 0; li < listener_count; li++) {
            if (listeners[li].fd >= 0) { close(listeners[li].fd); listeners[li].fd = -1; }
        }
        for (li = 0; li < quic_listener_count; li++) {
            if (quic_listeners[li].fd >= 0) { close(quic_listeners[li].fd); quic_listeners[li].fd = -1; }
        }
    }
    {
        uint64_t deadline = now_ms() + 10000;
        while (nchildren > 0) {
            pid_t pid;
            while ((pid = waitpid(-1, NULL, WNOHANG)) > 0) {
                mf_ctl_unregister_worker(mf_ctl, pid);
                for (i = 0; i < nchildren; i++) {
                    if (children[i] == pid) {
                        children[i] = children[--nchildren];
                        break;
                    }
                }
            }
            if (nchildren == 0 || now_ms() >= deadline) break;
            usleep(10000);
        }
        for (i = 0; i < nchildren; i++) {
            kill(children[i], SIGKILL);
            waitpid(children[i], NULL, 0);
        }
    }
    if (admin_fd >= 0) { close(admin_fd); admin_fd = -1; }
    if (admin_socket_path[0]) unlink(admin_socket_path);
    return 0;
}

static void worker_loop(void) {
    struct epoll_event events[128];
    unsigned li;
    /* Workers log asynchronously after fork; the master stays direct for
     * startup/error messages. */
    mf_log_enable_async();
    mf_log_reopen_requested = 0;
    drop_worker_privileges();
    /* Each forked worker gets its own request-ID sequence. */
    mf_log_reseed();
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
    /* One reserved descriptor lets accept_connections() drain the accept
     * queue instead of busy-looping when the fd limit is reached. */
    spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    /* Admin control socket: the listener fd was bound once in main()
     * before fork; each worker runs its own epoll thread on it, so the
     * worker's data-plane tag scheme stays untouched. */
    if (admin_fd >= 0) mf_admin_thread_start();
    /* Listening sockets were bound once by the master and inherited. */
    for (li = 0; li < listener_count; li++) {
        struct epoll_event ev;
        if (listeners[li].fd < 0) {
            fprintf(stderr, "listener %u was not initialized\n", li);
            exit(1);
        }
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
    for (li = 0; li < quic_listener_count; li++) {
        struct epoll_event qev;
        if (quic_listeners[li].fd < 0) {
            fprintf(stderr, "QUIC listener %u was not initialized\n", li);
            exit(1);
        }
        memset(&qev, 0, sizeof(qev));
        qev.events = EPOLLIN;
        qev.data.ptr = (void *)((uintptr_t)((quic_listeners[li].fd << 8) | 6));
        if (epoll_ctl(ep_fd, EPOLL_CTL_ADD, quic_listeners[li].fd, &qev)) {
            perror("epoll_ctl quic listen");
            exit(1);
        }
    }
    if (cache_global_init() != 0) exit(1);
    {
        struct sockaddr_storage addr;
        socklen_t len = sizeof(addr);
        memset(&addr, 0, sizeof(addr));
        if (!getsockname(listeners[0].fd, (struct sockaddr *)&addr, &len) &&
            addr.ss_family == AF_INET) {
            actual_port = ntohs(((struct sockaddr_in *)&addr)->sin_port);
        } else {
            actual_port = listeners[0].address.port;
        }
    }

    {
    int shutting_down = 0;
    uint64_t shutdown_deadline = 0;
    uint64_t next_ocsp_refresh = 0;
    while (!shutting_down || active_conns > 0 ||
           quic_udp_shutdown_pending() > 0) {
        int timeout = -1;
        int n, i;
        mf_log_handle_reopen();
        if (tls_ctx && now_ms() >= next_ocsp_refresh) {
            int refreshed = mf_tls_context_refresh_ocsp(tls_ctx);
            if (refreshed > 0)
                mf_log(MF_LOG_INFO,
                       "tls: refreshed OCSP staple for %d site(s)", refreshed);
            next_ocsp_refresh = now_ms() + 500;
        }
        if (!shutting_down && stopping) {
            shutting_down = 1;
            shutdown_deadline = now_ms() + 5000;
            /* Stop accepting new work and detach listeners from this worker.
             * Close idle connections; give active requests up to 5 s to finish. */
            for (li = 0; li < listener_count; li++) {
                if (listeners[li].fd >= 0) {
                    epoll_ctl(ep_fd, EPOLL_CTL_DEL, listeners[li].fd, NULL);
                    close(listeners[li].fd);
                    listeners[li].fd = -1;
                }
            }
            for (li = 0; li < quic_listener_count; li++) {
                /* Keep QUIC listeners readable while draining so ACKs and
                 * stream completion arrive; new connections are rejected in
                 * quic_handle_datagram() while quic_shutdown_active. */
            }
            quic_udp_begin_shutdown(shutdown_deadline);
            {
                Conn *kk = dl_head;
                while (kk) {
                    Conn *nx = kk->dl_next;
                    if (!kk->closing) {
                        if (kk->is_h2 && !kk->h2_stream) {
                            if (kk->h2s && h2_count_active(kk->h2s) == 0 &&
                                kk->h2s->out.len == 0)
                                conn_close(kk);
                            else
                                dl_set(kk, shutdown_deadline);
                        } else if (!kk->is_h2 && kk->state == 0 &&
                                   kk->in.len == 0) {
                            conn_close(kk);
                        } else {
                            dl_set(kk, shutdown_deadline);
                        }
                    }
                    kk = nx;
                }
            }
        }
        if (shutting_down && active_conns == 0 &&
            quic_udp_shutdown_pending() == 0)
            break;
        if (shutting_down && now_ms() >= shutdown_deadline) break;
        /* Zero-downtime config reload: pick up config path/generation
         * published in the SHM control block by the admin `reload`
         * command. Each process swaps its own cfg copy and re-points
         * its live connections' Site and Cache pointers (same site
         * index). */
        if (mf_ctl &&
            __atomic_load_n(&mf_ctl->config_gen, __ATOMIC_ACQUIRE) !=
                cfg_reload_gen_seen) {
            char path[MF_PATH_LEN], err[256];
            uint64_t gen = mf_ctl_config_snapshot(path, sizeof(path));
            if (gen) cfg_reload_gen_seen = gen;
            if (path[0]) {
                if (mf_cfg_reload(path, err, sizeof(err))) {
                    mf_log(MF_LOG_ERROR, "reload: %s", err);
                } else {
                    /* Preserve live rate-limit buckets and HMAC replay cache
                     * across config reloads; rules are read from the swapped
                     * site config on each request (tokens clamp to new caps). */
                    uint64_t gen = __atomic_load_n(&mf_ctl->config_gen,
                                                    __ATOMIC_ACQUIRE);
                    if (mf_ctl) {
                        mf_ctl_gateway_lock();
                        mf_ctl->gateway_reset_gen = gen;
                        mf_ctl_gateway_unlock();
                    }
                }
            }
        }
        if (dl_head) {
            int64_t ms = (int64_t)dl_head->deadline - (int64_t)now_ms();
            timeout = ms > 0 ? (int)(ms > 60000 ? 60000 : ms) : 0;
        }
        {
            int qt = quic_udp_next_timeout_ms();
            if (qt >= 0 && (timeout < 0 || qt < timeout)) timeout = qt;
        }
        /* Bound idle epoll waits so config-generation changes (admin reload)
         * and other SHM control state are picked up promptly even when no
         * socket traffic is arriving. 10 wakeups/s per idle worker is
         * negligible and avoids stale config on quiet workers. */
        if (timeout < 0 || timeout > 100) timeout = 100;
        if (shutting_down) {
            int64_t rem = (int64_t)shutdown_deadline - (int64_t)now_ms();
            if (rem <= 0) break;
            if (timeout > (int)rem) timeout = (int)rem;
            if (timeout > 50) timeout = 50;
        }
        n = epoll_wait(ep_fd, events, (int)(sizeof(events) / sizeof(events[0])),
                       timeout);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        dl_sweep();
        quic_udp_sweep(now_ms());
        quic_udp_handle_timers();
        if (shutting_down) quic_udp_drain_shutdown(now_ms());
        for (i = 0; i < n; i++) {
            if (events[i].data.ptr && (((uintptr_t)events[i].data.ptr & 7u) == 2u)) {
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
            if (events[i].data.ptr &&
                (((uintptr_t)events[i].data.ptr & 7u) == 6u)) {
                unsigned qj;
                int qfd = (int)((uintptr_t)events[i].data.ptr >> 8);
                for (qj = 0; qj < quic_listener_count; qj++)
                    if (quic_listeners[qj].fd == qfd) {
                        quic_handle_datagrams((int)qj);
                        break;
                    }
                continue;
            }
            if (events[i].data.ptr &&
                (((uintptr_t)events[i].data.ptr & 7u) == 5u)) {
                QuicH3Req *hreq = (QuicH3Req *)((uintptr_t)events[i].data.ptr &
                                                ~(uintptr_t)7u);
                quic_h3_req_event(hreq, events[i].events);
                continue;
            }
            if (events[i].data.ptr &&
                (((uintptr_t)events[i].data.ptr & 7u) == 4u)) {
                H2Stream *wst = (H2Stream *)((uintptr_t)events[i].data.ptr &
                                             ~(uintptr_t)7u);
                if (wst->conn && !wst->conn->closing && wst->used && wst->ws)
                    h2_ws_backend_event(wst->conn, wst, events[i].events);
                continue;
            }
            {
                uintptr_t tag = (uintptr_t)events[i].data.ptr;
                Conn *c = (Conn *)(tag & ~(uintptr_t)1);
                if (c->closing) continue;
                if (tag & 1u) {
                    /* Backend socket event. Ignored once the request has
                     * moved on (state != 1/3) or the conn is closing. */
                    if (c->is_h2) {
                        if (c->state == 1 && c->backend)
                            h2_on_backend_event(c, events[i].events);
                        continue;
                    }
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
                if (c->is_h2) {
                    h2_on_client_event(c, events[i].events);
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
    }
    reap_closed();
    quic_udp_shutdown();
    {
        unsigned s;
        for (s = 0; s < cfg.site_count; s++) cache_destroy(&caches[s]);
    }
    free(caches);
    {
        unsigned l;
        for (l = 0; l < listener_count; l++)
            if (listeners[l].fd >= 0) close(listeners[l].fd);
        for (l = 0; l < quic_listener_count; l++)
            if (quic_listeners[l].fd >= 0) close(quic_listeners[l].fd);
    }
    if (tls_ctx) {
        mf_tls_context_destroy(tls_ctx);
        tls_ctx = NULL;
        tls_cap = NULL;
    }
    if (admin_fd >= 0) { close(admin_fd); admin_fd = -1; }
    if (stopping && server_main_pid && getpid() != server_main_pid)
        kill(server_main_pid, SIGTERM);
    mf_log_flush(500);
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
    if (a->quic_listen_count != b->quic_listen_count) return 0;
    for (i = 0; i < a->quic_listen_count; i++)
        if (!address_equal(&a->quic_listen[i], &b->quic_listen[i])) return 0;
    if (a->quic_idle_timeout != b->quic_idle_timeout) return 0;
    if (a->cache_bytes != b->cache_bytes ||
        a->cache_file_max != b->cache_file_max ||
        a->cache_entries != b->cache_entries ||
        a->cache_revalidate != b->cache_revalidate ||
        a->max_header != b->max_header ||
        a->max_body != b->max_body ||
        a->header_timeout != b->header_timeout ||
        a->backend_timeout != b->backend_timeout)
        return 0;
    /* TLS policy that still requires a restart; certificate/key/CRL/OCSP
     * files are re-read into a fresh TLS context on reload. */
    if (a->tls_min_minor != b->tls_min_minor ||
        a->tls_tickets != b->tls_tickets ||
        a->tls_cert_compression != b->tls_cert_compression ||
        strcmp(a->tls_alpn, b->tls_alpn))
        return 0;
    return 1;
}

static int cfg_reload_validate_locked(const Config *nc, char *err,
                                      size_t err_len) {
    unsigned i, old_count = cfg.site_count;
    if (nc->site_count != old_count) {
        snprintf(err, err_len,
                 "reload: site count changed (%u -> %u); restart required",
                 old_count, nc->site_count);
        return -1;
    }
    if ((nc->workers ? nc->workers : 1) != cfg.workers ||
        (nc->max_connections ? nc->max_connections : 10000) !=
            cfg.max_connections ||
        nc->admin_listen != cfg.admin_listen ||
        strcmp(nc->admin_path, cfg.admin_path) ||
        strcmp(nc->log_file, cfg.log_file) ||
        strcmp(nc->run_user, cfg.run_user) ||
        strcmp(nc->run_group, cfg.run_group) ||
        strcmp(nc->chroot_dir, cfg.chroot_dir) ||
        strcmp(nc->pid_file, cfg.pid_file)) {
        snprintf(err, err_len,
                 "reload: global workers/max_connections/admin/log_file/process config changed; restart required");
        return -1;
    }
    for (i = 0; i < nc->site_count; i++) {
        if (!site_reload_safe(&cfg.sites[i], &nc->sites[i])) {
            snprintf(err, err_len,
                     "reload: site %u listener/cache/TLS policy changed; restart required", i);
            return -1;
        }
    }
    return 0;
}

/* Config is several MiB (fixed-size site tables), so config reloads must
 * not allocate it on a thread stack: the default 8 MiB stack can be close
 * to exhaustion and touched pages would stay resident per worker. */
static Config *cfg_load_alloc(const char *path, char *e, size_t elen) {
    Config *nc = mmap(NULL, sizeof(*nc), PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (nc == MAP_FAILED) {
        snprintf(e, elen, "out of memory");
        return NULL;
    }
    /* config_load expects a pre-defaulted Config (as in main). */
    config_defaults(nc);
    if (config_load(path, nc, e, elen)) {
        munmap(nc, sizeof(*nc));
        return NULL;
    }
    return nc;
}

static void cfg_free_alloc(Config *nc) {
    if (nc) munmap(nc, sizeof(*nc));
}

int mf_cfg_validate(const char *path, char *err, size_t err_len) {
    Config *nc;
    char e[256];
    int rc;
    nc = cfg_load_alloc(path, e, sizeof(e));
    if (!nc) {
        snprintf(err, err_len, "config error: %s", e);
        return -1;
    }
    mf_cfg_lock();
    rc = cfg_reload_validate_locked(nc, err, err_len);
    mf_cfg_unlock();
    cfg_free_alloc(nc);
    return rc;
}

int mf_cfg_reload(const char *path, char *err, size_t err_len) {
    Config *nc;
    char e[256];
    Site *old_base;
    unsigned old_count;
    MfTlsContext *new_tls = NULL;
    const MfTlsCapability *new_cap = NULL;
    MfTlsContext *old_tls = NULL;

    nc = cfg_load_alloc(path, e, sizeof(e));
    if (!nc) {
        snprintf(err, err_len, "config error: %s", e);
        return -1;
    }
    mf_cfg_lock();
    if (cfg_reload_validate_locked(nc, err, err_len)) {
        mf_cfg_unlock();
        cfg_free_alloc(nc);
        return -1;
    }
    old_base = cfg.sites;
    old_count = cfg.site_count;
    /* Build the replacement TLS context from the new config before touching
     * live state; a failure leaves the running config intact. Existing
     * connections keep the old (refcounted) context until they close. */
    old_tls = tls_ctx;
    if (old_tls && setup_tls_for(nc, &new_tls, &new_cap, 0)) {
        mf_cfg_unlock();
        cfg_free_alloc(nc);
        snprintf(err, err_len, "TLS configuration reload failed");
        return -1;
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
        /* Reloaded site policy/transform settings must not be masked by a
         * previously cached response template on a keep-alive connection. */
        c->fast_valid = 0;
    }
    /* Copy only the populated sites into the same cfg.sites storage so
     * pointers taken above stay valid and alias the new Site objects.  A
     * whole-struct assignment would also touch all 32 inline Site slots
     * (~6.8 MiB), faulting unused pages into RSS on reload. */
    cfg.workers = nc->workers;
    cfg.max_connections = nc->max_connections;
    cfg.admin_listen = nc->admin_listen;
    memcpy(cfg.admin_path, nc->admin_path, sizeof(cfg.admin_path));
    memcpy(cfg.log_file, nc->log_file, sizeof(cfg.log_file));
    memcpy(cfg.run_user, nc->run_user, sizeof(cfg.run_user));
    memcpy(cfg.run_group, nc->run_group, sizeof(cfg.run_group));
    memcpy(cfg.chroot_dir, nc->chroot_dir, sizeof(cfg.chroot_dir));
    memcpy(cfg.pid_file, nc->pid_file, sizeof(cfg.pid_file));
    for (unsigned i = 0; i < old_count; i++) cfg.sites[i] = nc->sites[i];
    cfg.site_count = nc->site_count;
    cfg.site_implicit = nc->site_implicit;
    for (unsigned i = 0; i < old_count; i++) {
        if (caches) caches[i].cache_max_age = cfg.sites[i].cache_max_age;
    }
    refresh_listener_defaults();
    if (old_tls && new_tls) {
        tls_ctx = new_tls;
        tls_cap = new_cap;
        mf_tls_context_retire(old_tls);
    }
    mf_cfg_unlock();
    cfg_free_alloc(nc);
    return 0;
}

const char *mf_config_path(void) {
    return g_cfg_path[0] ? g_cfg_path : NULL;
}

/* ---------- main ---------- */

static void on_sighup(int sig) {
    (void)sig;
    mf_log_reopen_requested = 1; /* async-signal-safe flag assignment */
}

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
    sa.sa_handler = on_sighup;
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
}

static void default_config_path(char *out, size_t cap) {
    ssize_t n = readlink("/proc/self/exe", out, cap - 1);
    char *slash;
    if (n <= 0) {
        snprintf(out, cap, "minnow.conf");
        return;
    }
    out[n] = 0;
    slash = strrchr(out, '/');
    if (slash) snprintf(slash + 1, (size_t)(out + n - slash), "minnow.conf");
    else snprintf(out, cap, "minnow.conf");
}

/* CLI control verbs (the `minnow list|pause|...` shell experience).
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
static int admin_client_mode(const char *prog, const char *cmd,
                             const char *arg) {
    char line[512];
    Buffer reply = {0};
    const char *path = mf_admin_socket_path();
    int n = snprintf(line, sizeof(line), "%s", cmd);
    if (arg && arg[0]) {
        if ((size_t)n + 1 + strlen(arg) < sizeof(line) - 1) {
            line[n++] = ' ';
            memcpy(line + n, arg, strlen(arg) + 1);
        }
    }
    strncat(line, "\n", sizeof(line) - strlen(line) - 1);
    if (mf_admin_request(path, line, &reply)) {
        int e = errno;
        fprintf(stderr, "%s: cannot connect to admin socket '%s': %s%s\n",
                prog, path, strerror(e),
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

static const char *program_name(const char *arg0) {
    const char *slash;
    if (!arg0 || !arg0[0]) return "minnow";
    slash = strrchr(arg0, '/');
    return slash && slash[1] ? slash + 1 : arg0;
}

static void print_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Minnow web server\n"
        "\n"
        "Usage:\n"
        "  %s [options] [config-file]\n"
        "  %s [options] --admin <socket> <command> [arg]\n"
        "\n"
        "With no config file, Minnow reads minnow.conf in the current\n"
        "directory, then looks beside the executable. Server control commands\n"
        "may also be invoked directly (for example: %s stats).\n"
        "\n"
        "Options:\n"
        "  -h, --help           Show this help message and exit\n"
        "  -V, -v, --version    Show version and TLS backend information\n"
        "      --tls-features   Print TLS backend capability flags and exit\n"
        "  -c, --config FILE    Use FILE as the server configuration\n"
        "  -a, --admin SOCKET   Send a control command to SOCKET\n"
        "  -t, --test-config    Test configuration and TLS material, then exit\n"
        "  -T, --dump-config    Print the effective configuration and exit\n"
        "      --               End option processing\n"
        "\n"
        "Control commands:\n"
        "  ping                 Check that the admin socket answers\n"
        "  list                 List sites with state, counters and listeners\n"
        "  status <site>        Show resolved settings for one site\n"
        "  stats                Show worker, connection and request totals\n"
        "  conns                Show the live connection table\n"
        "  pause <site>         Return 503 for new requests on a site\n"
        "  resume <site>        Resume a paused site (alias: enable)\n"
        "  drain <site>         Drain a site (new requests get 503)\n"
        "  undrain <site>       Stop draining a site\n"
        "  log_level [level]    Get or set runtime log level\n"
        "  log_format [format]  Get or set runtime log format\n"
        "  reload [path]        Reload configuration without downtime\n"
        "  quit                 Gracefully stop all workers\n"
        "  help                 Show admin protocol help\n"
        "\n"
        "Examples:\n"
        "  %s\n"
        "  %s /etc/minnow/minnow.conf\n"
        "  %s --admin /run/minnow-admin.sock stats\n",
        prog, prog, prog, prog, prog, prog);
}

static void print_tls_features(void) {
    MfTlsContext *tctx = NULL;
    const MfTlsCapability *tcap = NULL;
    mf_tls_context_create(&tctx, &tcap);
    printf("backend=%s cert_compression_zlib=%d mldsa=%d quic_tls=%d "
           "early_data=%d ech=%d mtls=%d\n",
           (tcap && tcap->name) ? tcap->name : "none",
           (tcap && tcap->cert_compression) ? 1 : 0,
           (tcap && tcap->mldsa) ? 1 : 0,
           (tcap && tcap->quic_tls) ? 1 : 0,
           (tcap && tcap->early_data) ? 1 : 0,
           (tcap && tcap->ech) ? 1 : 0,
           (tcap && tcap->mtls) ? 1 : 0);
    if (tctx) mf_tls_context_destroy(tctx);
}

static void print_version(void) {
    MfTlsContext *tctx = NULL;
    const MfTlsCapability *tcap = NULL;
    const char *name = NULL, *ver = NULL;
    mf_tls_context_create(&tctx, &tcap);
    if (tcap) {
        name = tcap->name;
        ver = tcap->version;
    }
    if (name && ver && (!strchr(ver, ' ') || strncmp(ver, name, strlen(name)) != 0))
        printf("minnow %s (TLS: %s %s)\n", MF_VERSION, name, ver);
    else
        printf("minnow %s (TLS: %s)\n", MF_VERSION, ver ? ver : "none");
    if (tctx) mf_tls_context_destroy(tctx);
}

/* Builds the shared TLS context before fork: per-site cert/key material,
 * context-wide floors and explicit fail-closed capability checks. */
static int setup_tls_for(const Config *conf, MfTlsContext **ctx_out,
                          const MfTlsCapability **cap_out, int verbose) {
    unsigned i, j;
    int first = -1, all13 = 1, all_tickets = 1;
    int any_early = 0, early_site = -1, early_line = 0;
    char err[256];
    MfTlsContext *nctx = NULL;
    const MfTlsCapability *ncap = NULL;

    for (i = 0; i < conf->site_count; i++) {
        const Site *s = &conf->sites[i];
        if (!s->tls_listen_count && !s->quic_listen_count) continue;
        if (first < 0) first = (int)i;
        if (s->tls_min_minor != 3) all13 = 0;
        if (!s->tls_tickets) all_tickets = 0;
        if (s->tls_early_data && !any_early) {
            any_early = 1;
            early_site = (int)i;
            early_line = s->tls_early_data_line;
        }
    }
    if (first < 0) {
        *ctx_out = NULL;
        *cap_out = NULL;
        return 0;
    }

    if (!mf_tls_context_create(&nctx, &ncap) || !nctx) {
        fprintf(stderr, "tls: backend initialisation failed\n");
        return -1;
    }
    if (mf_tls_context_set_min_version(nctx, 1, all13 ? 3 : 2) != 0) {
        fprintf(stderr, "tls: backend refused tls_min_version\n");
        goto fail;
    }
    err[0] = 0;
    {
        /* Global ALPN fallback is the union of every TLS site's list; the
         * OpenSSL backend selects per-site from the SNI-selected material and
         * mbedTLS enforces the per-site list after the handshake. */
        char union_alpn[4096];
        size_t ulen = 0;
        for (i = 0; i < conf->site_count; i++) {
            const Site *s = &conf->sites[i];
            const char *p;
            if (!s->tls_listen_count && !s->quic_listen_count) continue;
            p = s->tls_alpn;
            while (p && *p) {
                const char *comma = strchr(p, ',');
                size_t tl = comma ? (size_t)(comma - p) : strlen(p);
                int dup = 0;
                size_t k = 0;
                if (tl == 0) break;
                while (k < ulen) {
                    const char *cp = memchr(union_alpn + k, ',', ulen - k);
                    size_t have = cp ? (size_t)(cp - (union_alpn + k))
                                      : (ulen - k);
                    if (have == tl &&
                        memcmp(union_alpn + k, p, tl) == 0) { dup = 1; break; }
                    if (!cp) break;
                    k += have + 1;
                }
                if (!dup && ulen + tl + (ulen ? 1 : 0) < sizeof(union_alpn)) {
                    if (ulen) union_alpn[ulen++] = ',';
                    memcpy(union_alpn + ulen, p, tl);
                    ulen += tl;
                }
                if (!comma) break;
                p = comma + 1;
            }
        }
        union_alpn[ulen] = 0;
        if (mf_tls_context_set_alpn(nctx,
                                    ulen ? union_alpn : "http/1.1",
                                    err, sizeof(err)) != 0) {
            fprintf(stderr, "tls: tls_alpn: %s\n", err);
            goto fail;
        }
    }
    if (mf_tls_context_set_tickets(nctx, all_tickets) != 0) {
        fprintf(stderr, "tls: session tickets requested but unavailable\n");
        goto fail;
    }
    if (any_early) {
        if (!ncap || !ncap->early_data ||
            mf_tls_context_set_early_data(nctx, 1) != 0) {
            fprintf(stderr,
                    "tls: site %d (config line %d): tls_early_data 1 (QUIC 0-RTT) "
                    "is not supported by %s %s\n",
                    early_site, early_line,
                    (ncap && ncap->name) ? ncap->name : "backend",
                    (ncap && ncap->version) ? ncap->version : "?");
            goto fail;
        }
    }
    for (i = 0; i < conf->site_count; i++) {
        const Site *s = &conf->sites[i];
        if (!s->tls_listen_count && !s->quic_listen_count) continue;
        if ((s->tls_cert_pq[0] || s->tls_key_pq[0]) &&
            (!ncap || !ncap->mldsa)) {
            int line = s->tls_cert_pq[0] ? s->tls_cert_pq_line
                                         : s->tls_key_pq_line;
            if (!line) line = s->tls_listen_line[0];
            fprintf(stderr,
                    "tls: site %u (config line %d): tls_cert_pq/tls_key_pq "
                    "(ML-DSA) are not supported by %s %s\n",
                    i, line,
                    (ncap && ncap->name) ? ncap->name : "backend",
                    (ncap && ncap->version) ? ncap->version : "?");
            goto fail;
        }
        if (s->tls_cert_compression && (!ncap || !ncap->cert_compression)) {
            int line = s->tls_cert_compression_line
                           ? s->tls_cert_compression_line
                           : s->tls_listen_line[0];
            fprintf(stderr,
                    "tls: site %u (config line %d): tls_cert_compression (RFC 8879 zlib) "
                    "is not supported by %s %s (requires OpenSSL >= 4.0 built with zlib)\n",
                    i, line,
                    (ncap && ncap->name) ? ncap->name : "backend",
                    (ncap && ncap->version) ? ncap->version : "?");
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
            src.cert_compression = s->tls_cert_compression ? 1 : 0;
            src.cert_comp_line = (unsigned)(s->tls_cert_compression_line
                                                ? s->tls_cert_compression_line
                                                : s->tls_listen_line[0]);
            snprintf(src.client_ca_path, sizeof(src.client_ca_path), "%s",
                     s->tls_client_ca);
            snprintf(src.crl_path, sizeof(src.crl_path), "%s", s->tls_crl);
            src.verify_client = s->tls_verify_client;
            src.alpn = s->tls_alpn;
            err[0] = 0;
            if (mf_tls_context_add_cert(nctx, &src, err, sizeof(err))) {
                fprintf(stderr, "tls: site %u: %s\n", i, err);
                goto fail;
            }
        }
        if (s->tls_ocsp_staple[0]) {
            err[0] = 0;
            if (mf_tls_context_add_ocsp(nctx, i, s->tls_ocsp_staple,
                                        err, sizeof(err))) {
                fprintf(stderr, "tls: site %u tls_ocsp_staple: %s\n",
                        i, err);
                goto fail;
            }
        }
    }
    for (i = 0; i < conf->site_count; i++) {
        const Site *s = &conf->sites[i];
        if (!s->tls_listen_count && !s->quic_listen_count) continue;
        if (!s->tls_ech_key[0] && !s->tls_ech_config[0]) continue;
        if (!ncap || !ncap->ech) {
            int line = s->tls_ech_key[0] ? s->tls_ech_key_line
                                          : s->tls_ech_config_line;
            fprintf(stderr,
                    "tls: site %u (config line %d): ECH (RFC 9849) is not "
                    "supported by %s %s\n",
                    i, line,
                    (ncap && ncap->name) ? ncap->name : "backend",
                    (ncap && ncap->version) ? ncap->version : "?");
            goto fail;
        }
        if (s->tls_ech_key[0]) {
            err[0] = 0;
            if (mf_tls_context_add_ech(nctx, s->tls_ech_key,
                                       err, sizeof(err))) {
                fprintf(stderr, "tls: site %u tls_ech_key: %s\n", i, err);
                goto fail;
            }
        }
        if (s->tls_ech_config[0] &&
            (!s->tls_ech_key[0] ||
             strcmp(s->tls_ech_config, s->tls_ech_key) != 0)) {
            err[0] = 0;
            if (mf_tls_context_add_ech(nctx, s->tls_ech_config,
                                       err, sizeof(err))) {
                fprintf(stderr, "tls: site %u tls_ech_config: %s\n", i, err);
                goto fail;
            }
        }
    }
    err[0] = 0;
    if (mf_tls_context_finalize(nctx, err, sizeof(err))) {
        fprintf(stderr, "tls: %s\n", err);
        goto fail;
    }
    if (verbose)
        fprintf(stderr, "tls: %s %s (TLS 1.2-1.3, tickets=%d, ocsp=%d, crl=%d, "
                "pq_kex=%d, pq_auth=%d)\n",
                (ncap && ncap->name) ? ncap->name : "backend",
                (ncap && ncap->version) ? ncap->version : "?",
                ncap ? ncap->tickets : 0,
                ncap ? ncap->ocsp_stapling : 0,
                ncap ? ncap->crl : 0,
                ncap ? ncap->mlkem : 0,
                ncap ? ncap->mldsa : 0);
    *ctx_out = nctx;
    *cap_out = ncap;
    return 0;

fail:
    if (nctx) {
        mf_tls_context_destroy(nctx);
        nctx = NULL;
        ncap = NULL;
    }
    return -1;
}



static void config_dump_addr(const Address *a, char *out, size_t cap) {
    char ip[INET6_ADDRSTRLEN];
    if (a->is_unix) {
        snprintf(out, cap, "unix:%.60s", a->path);
        return;
    }
    if (a->is_hostname) {
        snprintf(out, cap, "%.64s:%u", a->host, (unsigned)a->port);
        return;
    }
    if (a->ipv6) {
        inet_ntop(AF_INET6, a->v6, ip, sizeof(ip));
        snprintf(out, cap, "[%s]:%u", ip, (unsigned)a->port);
    } else {
        inet_ntop(AF_INET, a->v4, ip, sizeof(ip));
        snprintf(out, cap, "%s:%u", ip, (unsigned)a->port);
    }
}

static void dump_config(FILE *out, const Config *c) {
    unsigned i, k;
    fprintf(out, "workers %u;\n", c->workers);
    fprintf(out, "max_connections %u;\n", c->max_connections);
    if (c->admin_listen)
        fprintf(out, "admin_listen %s;\n",
                c->admin_path[0] ? c->admin_path : "(default)");
    else
        fprintf(out, "admin_listen none;\n");
    if (c->log_file[0]) fprintf(out, "log_file %s;\n", c->log_file);
    if (c->run_user[0]) fprintf(out, "user %s;\n", c->run_user);
    if (c->run_group[0]) fprintf(out, "group %s;\n", c->run_group);
    if (c->chroot_dir[0]) fprintf(out, "chroot %s;\n", c->chroot_dir);
    if (c->pid_file[0]) fprintf(out, "pid_file %s;\n", c->pid_file);
    for (i = 0; i < c->site_count; i++) {
        const Site *s = &c->sites[i];
        fprintf(out, "server {\n");
        for (k = 0; k < s->listen_count; k++) {
            char a[80];
            config_dump_addr(&s->listen[k], a, sizeof(a));
            fprintf(out, "    listen %s;\n", a);
        }
        for (k = 0; k < s->tls_listen_count; k++) {
            char a[80];
            config_dump_addr(&s->tls_listen[k], a, sizeof(a));
            fprintf(out, "    tls_listen %s;\n", a);
        }
        for (k = 0; k < s->quic_listen_count; k++) {
            char a[80];
            config_dump_addr(&s->quic_listen[k], a, sizeof(a));
            fprintf(out, "    quic_listen %s;\n", a);
        }
        for (k = 0; k < s->name_count; k++)
            if (s->names[k].name[0])
                fprintf(out, "    server_name %s%s;\n", s->names[k].name,
                        s->names[k].is_default ? " (default_server)" : "");
        fprintf(out, "    root %s;\n", s->root);
        fprintf(out, "    index %s;\n", s->index);
        fprintf(out, "    header_timeout %u;\n", s->header_timeout);
        fprintf(out, "    body_timeout %u;\n", s->body_timeout);
        fprintf(out, "    keepalive_timeout %u;\n", s->keepalive_timeout);
        fprintf(out, "    send_timeout %u;\n", s->send_timeout);
        fprintf(out, "    backend_timeout %u;\n", s->backend_timeout);
        fprintf(out, "    max_header %zu;\n", s->max_header);
        fprintf(out, "    max_body %zu;\n", s->max_body);
        fprintf(out, "    max_connections %u;\n", s->max_connections);
        fprintf(out, "    cache_size %zu;\n", s->cache_bytes);
        fprintf(out, "    cache_file_max %zu;\n", s->cache_file_max);
        fprintf(out, "    cache_entries %u;\n", s->cache_entries);
        fprintf(out, "    cache_revalidate %u;\n", s->cache_revalidate);
        fprintf(out, "    cache_max_age %u;\n", s->cache_max_age);
        fprintf(out, "    gzip %d;\n", s->gzip ? 1 : 0);
        fprintf(out, "    gzip_level %u;\n", s->gzip_level);
        fprintf(out, "    gzip_min_size %zu;\n", s->gzip_min_size);
        fprintf(out, "    gzip_max_size %zu;\n", s->gzip_max_size);
        fprintf(out, "    precompressed %d;\n", s->precompressed ? 1 : 0);
        fprintf(out, "    prefer_precompressed %d;\n",
                s->prefer_precompressed ? 1 : 0);
        fprintf(out, "    http2 %d;\n", s->http2 ? 1 : 0);
        fprintf(out, "    http2_max_streams %u;\n", s->http2_max_streams);
        fprintf(out, "    http2_max_header_list %zu;\n",
                s->http2_max_header_list);
        fprintf(out, "    http2_prior_knowledge %d;\n",
                s->http2_prior_knowledge ? 1 : 0);
        fprintf(out, "    early-hints %u;\n", s->early_hints ? 1 : 0);
        if (s->redirect_url[0])
            fprintf(out, "    redirect %s;\n", s->redirect_url);
        if (s->health_path[0])
            fprintf(out, "    health_path %s;\n", s->health_path);
        if (s->metrics_path[0])
            fprintf(out, "    metrics_path %s;\n", s->metrics_path);
        fprintf(out, "    api_auth %d;\n", s->api_auth ? 1 : 0);
        fprintf(out, "    request_signing %d;\n",
                s->request_signing ? 1 : 0);
        fprintf(out, "    log_level %s;\n",
                mf_log_level_name((MfLogLevel)s->log_level));
        fprintf(out, "    log_format %s;\n",
                mf_log_format_name((MfLogFormat)s->log_format));
        if (s->tls_cert[0]) fprintf(out, "    tls_cert %s;\n", s->tls_cert);
        if (s->tls_key[0]) fprintf(out, "    tls_key %s;\n", s->tls_key);
        if (s->tls_crl[0]) fprintf(out, "    tls_crl %s;\n", s->tls_crl);
        if (s->tls_client_ca[0])
            fprintf(out, "    tls_client_ca %s;\n", s->tls_client_ca);
        if (s->tls_verify_client)
            fprintf(out, "    tls_verify_client %u;\n", s->tls_verify_client);
        fprintf(out, "    tls_min_version 1.%u;\n", s->tls_min_minor);
        fprintf(out, "    tls_alpn %s;\n", s->tls_alpn);
        for (k = 0; k < s->route_count; k++) {
            const Route *rt = &s->routes[k];
            char a[80];
            config_dump_addr(&rt->address, a, sizeof(a));
            fprintf(out, "    %s %s %s", rt->type == ROUTE_PROXY ? "proxy" :
                    (rt->type == ROUTE_FASTCGI ? "fastcgi" : "ws"),
                    rt->prefix, a);
            if (rt->type == ROUTE_FASTCGI && rt->script[0])
                fprintf(out, " %s", rt->script);
            fprintf(out, ";\n");
        }
        fprintf(out, "}\n");
    }
}

int main(int argc, char **argv) {
    char err[256];
    char conf_path[MF_PATH_LEN];
    const char *conf = NULL;
    unsigned i;

    const char *prog = program_name(argc > 0 ? argv[0] : NULL);
    const char *admin_sock = NULL;
    const char *admin_cmd = NULL;
    const char *admin_arg = NULL;
    int test_config = 0, dump_config_out = 0;

    config_defaults(&cfg);
    {
        int i = 1;
        while (i < argc) {
            const char *a = argv[i];
            if (!strcmp(a, "--")) {
                i++;
                break;
            }
            {
                if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
                    print_usage(stdout, prog);
                    return 0;
                }
                if (!strcmp(a, "-V") || !strcmp(a, "-v") ||
                    !strcmp(a, "--version")) {
                    print_version();
                    return 0;
                }
                if (!strcmp(a, "--tls-features")) {
                    print_tls_features();
                    return 0;
                }
                if (!strcmp(a, "-t") || !strcmp(a, "--test-config")) {
                    test_config = 1;
                    i++;
                    continue;
                }
                if (!strcmp(a, "-T") || !strcmp(a, "--dump-config")) {
                    dump_config_out = 1;
                    i++;
                    continue;
                }
                if (!strcmp(a, "-a") || !strcmp(a, "--admin")) {
                    if (i + 1 >= argc) {
                        fprintf(stderr, "%s: option '%s' requires a socket path\n",
                                prog, a);
                        fprintf(stderr, "Try '%s --help' for usage.\n", prog);
                        return 2;
                    }
                    if (admin_sock) {
                        fprintf(stderr, "%s: duplicate admin socket option\n", prog);
                        return 2;
                    }
                    admin_sock = argv[i + 1];
                    i += 2;
                    continue;
                }
                if (!strncmp(a, "--admin=", 8)) {
                    if (!a[8]) {
                        fprintf(stderr, "%s: option '--admin' requires a socket path\n", prog);
                        return 2;
                    }
                    if (admin_sock) {
                        fprintf(stderr, "%s: duplicate admin socket option\n", prog);
                        return 2;
                    }
                    admin_sock = a + 8;
                    i++;
                    continue;
                }
                if (!strcmp(a, "-c") || !strcmp(a, "--config")) {
                    if (i + 1 >= argc) {
                        fprintf(stderr, "%s: option '%s' requires a config file\n",
                                prog, a);
                        fprintf(stderr, "Try '%s --help' for usage.\n", prog);
                        return 2;
                    }
                    if (conf) {
                        fprintf(stderr, "%s: configuration file specified more than once\n", prog);
                        return 2;
                    }
                    conf = argv[i + 1];
                    i += 2;
                    continue;
                }
                if (!strncmp(a, "--config=", 9)) {
                    if (!a[9]) {
                        fprintf(stderr, "%s: option '--config' requires a config file\n", prog);
                        return 2;
                    }
                    if (conf) {
                        fprintf(stderr, "%s: configuration file specified more than once\n", prog);
                        return 2;
                    }
                    conf = a + 9;
                    i++;
                    continue;
                }
                if (a[0] == '-' && a[1] != '\0') {
                    fprintf(stderr, "%s: unknown option '%s'\n", prog, a);
                    fprintf(stderr, "Try '%s --help' for usage.\n", prog);
                    return 2;
                }
            }
            break;
        }
        /* A leading control verb (with no explicit --admin) acts as a client
         * unless a readable file with that name exists. Bare 'help' is local
         * help unless --admin was supplied. */
        if (!admin_sock && i < argc && !strcmp(argv[i], "help") &&
            access(argv[i], R_OK) != 0) {
            print_usage(stdout, prog);
            return 0;
        }
        if (admin_sock) {
            if (i >= argc || !is_admin_verb(argv[i])) {
                fprintf(stderr, "%s: --admin requires a control command\n", prog);
                fprintf(stderr, "Try '%s --help' for usage.\n", prog);
                return 2;
            }
            admin_cmd = argv[i++];
            if (i < argc) admin_arg = argv[i++];
            if (i < argc) {
                fprintf(stderr, "%s: unexpected argument '%s'\n", prog, argv[i]);
                return 2;
            }
            if (setenv("MFWS_ADMIN", admin_sock, 1)) {
                perror("setenv");
                return 1;
            }
            return admin_client_mode(prog, admin_cmd, admin_arg);
        }
        if (i < argc && is_admin_verb(argv[i]) && access(argv[i], R_OK) != 0) {
            admin_cmd = argv[i++];
            if (i < argc) admin_arg = argv[i++];
            if (i < argc) {
                fprintf(stderr, "%s: unexpected argument '%s'\n", prog, argv[i]);
                return 2;
            }
            return admin_client_mode(prog, admin_cmd, admin_arg);
        }
        if (conf) {
            if (i < argc) {
                fprintf(stderr, "%s: unexpected argument '%s'\n", prog, argv[i]);
                return 2;
            }
        } else if (i < argc) {
            conf = argv[i++];
            if (i < argc) {
                fprintf(stderr, "%s: unexpected argument '%s'\n", prog, argv[i]);
                return 2;
            }
        }
    }
    if (!conf) {
        if (access("minnow.conf", R_OK) == 0) {
            conf = "minnow.conf";
        } else {
            default_config_path(conf_path, sizeof(conf_path));
            if (access(conf_path, R_OK) == 0) conf = conf_path;
        }
    }
    if ((test_config || dump_config_out) && !conf) {
        fprintf(stderr, "%s: no configuration file found\n", prog);
        return 1;
    }
    if (conf) snprintf(g_cfg_path, sizeof(g_cfg_path), "%s", conf);
    if (conf && config_load(conf, &cfg, err, sizeof(err))) {
        fprintf(stderr, "config error: %s\n", err);
        return 1;
    }
    if (cfg.log_file[0]) {
        int lfd = open(cfg.log_file,
                       O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (lfd < 0) {
            fprintf(stderr, "config error: log_file %s: %s\n",
                    cfg.log_file, strerror(errno));
            return 1;
        }
        close(lfd);
    }
    if (resolve_ops_config(&cfg, err, sizeof(err))) {
        fprintf(stderr, "config error: %s\n", err);
        return 1;
    }
    if (test_config || dump_config_out) {
        MfTlsContext *tctx = NULL;
        const MfTlsCapability *tcap = NULL;
        if (setup_tls_for(&cfg, &tctx, &tcap, 0)) {
            fprintf(stderr, "minnow: configuration file %s test failed\n", conf);
            return 1;
        }
        if (tctx) mf_tls_context_destroy(tctx);
        if (dump_config_out) {
            dump_config(stdout, &cfg);
            return 0;
        }
        printf("minnow: configuration file %s test is successful\n", conf);
        return 0;
    }
    if (!cfg.workers) cfg.workers = 1;
    if (!cfg.max_connections) cfg.max_connections = 10000;

    /* Initialize logging from config defaults (site 0 = implicit/global). */
    {
        MfLogLevel lvl = (MfLogLevel)cfg.sites[0].log_level;
        MfLogFormat fmt = (MfLogFormat)cfg.sites[0].log_format;
        mf_log_init(lvl, fmt, 1); /* to_stderr */
        if (cfg.log_file[0] && mf_log_set_file(cfg.log_file)) {
            fprintf(stderr, "minnow: log_file %s: %s\n",
                    cfg.log_file, strerror(errno));
            return 1;
        }
    }

    mf_log(MF_LOG_INFO, "minnow/%s starting: workers=%u max_connections=%u",
           MF_VERSION, cfg.workers, cfg.max_connections);

    if (setup_tls_for(&cfg, &tls_ctx, &tls_cap, 1)) return 1;
    quic_secret_init();

    /* The listener table is built here (build_listeners); sockets are
     * still created later in the worker loop. */
    build_listeners();
    build_quic_listeners();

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
    {
        unsigned qi;
        for (qi = 0; qi < quic_listener_count; qi++) {
            char addr[64];
            const Address *a = &quic_listeners[qi].address;
            if (a->ipv6) {
                char ip[INET6_ADDRSTRLEN];
                inet_ntop(AF_INET6, a->v6, ip, sizeof(ip));
                snprintf(addr, sizeof(addr), "[%s]:%u", ip, a->port);
            } else {
                char ip[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, a->v4, ip, sizeof(ip));
                snprintf(addr, sizeof(addr), "%s:%u", ip, a->port);
            }
            mf_log(MF_LOG_INFO, "listening on %s (quic/udp)", addr);
        }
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
    {
        int rc = run_master();
        mf_ctl_destroy();
        if (cfg.pid_file[0]) unlink(cfg.pid_file);
        return rc;
    }
}




