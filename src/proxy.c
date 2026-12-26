/* HTTP reverse proxy backend (e.g. Node.js app servers).
 *
 * Upstream connections are pooled per worker and reused for keep-alive
 * requests, hop-by-hop headers are stripped and chunked responses are
 * de-chunked. Small responses are buffered and re-framed for the client with
 * an accurate Content-Length; large/SSE responses stream straight through.
 */
#include "backend.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/un.h>
#include "resolver.h"
#endif

/* Responses larger than this are streamed to the client instead of being
 * buffered in memory (response transforms/gzip only apply to buffered
 * responses). */
#define PROXY_STREAM_THRESHOLD (256u * 1024u)
#define PROXY_MAX_HEADER (64u * 1024u)
#define PROXY_POOL_MAX 32
#define PROXY_POOL_IDLE_MS 30000ull

typedef struct {
    int fd;
    Address addr;
    uint64_t last_ms;
} ProxyPoolEntry;

static ProxyPoolEntry proxy_pool[PROXY_POOL_MAX];
static unsigned proxy_pool_count;

static uint64_t proxy_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static void proxy_pool_drop(unsigned i) {
    if (i >= proxy_pool_count) return;
    if (proxy_pool[i].fd >= 0) close(proxy_pool[i].fd);
    proxy_pool[i] = proxy_pool[--proxy_pool_count];
}

static void proxy_pool_prune(uint64_t now) {
    unsigned i = 0;
    while (i < proxy_pool_count) {
        if (now - proxy_pool[i].last_ms > PROXY_POOL_IDLE_MS)
            proxy_pool_drop(i);
        else
            i++;
    }
}

static int proxy_pool_get(const Address *addr) {
    uint64_t now = proxy_now_ms();
    unsigned i = 0;
    while (i < proxy_pool_count) {
        if (now - proxy_pool[i].last_ms > PROXY_POOL_IDLE_MS) {
            proxy_pool_drop(i);
            continue;
        }
        if (address_equal(&proxy_pool[i].addr, addr)) {
            int fd = proxy_pool[i].fd;
            proxy_pool[i] = proxy_pool[--proxy_pool_count];
            return fd;
        }
        i++;
    }
    return -1;
}

static void proxy_pool_put(int fd, const Address *addr) {
    uint64_t now = proxy_now_ms();
    unsigned i;
    if (fd < 0) return;
    proxy_pool_prune(now);
    if (proxy_pool_count >= PROXY_POOL_MAX) {
        unsigned oldest = 0;
        for (i = 1; i < proxy_pool_count; i++)
            if (proxy_pool[i].last_ms < proxy_pool[oldest].last_ms)
                oldest = i;
        proxy_pool_drop(oldest);
    }
    proxy_pool[proxy_pool_count].fd = fd;
    proxy_pool[proxy_pool_count].addr = *addr;
    proxy_pool[proxy_pool_count].last_ms = now;
    proxy_pool_count++;
}

static int proxy_header_has_token(Slice value, const char *token) {
    size_t i = 0, tl = strlen(token);
    while (i < value.n) {
        size_t start, end, k;
        int eq = 1;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' ||
                                value.p[i] == ',')) i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' ||
                                value.p[end - 1] == '\t')) end--;
        if (end - start != tl) continue;
        for (k = 0; k < tl; k++) {
            char a = value.p[start + k];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (a != token[k]) { eq = 0; break; }
        }
        if (eq) return 1;
    }
    return 0;
}

typedef struct Proxy {
    const BackendOps *ops;
    int fd;
    const MfClient *client; /* server-owned client sink (plain or TLS) */
    Buffer send;     /* request bytes not yet written */
    Buffer recv;     /* raw backend bytes not yet consumed by the parser */
    size_t parsed;   /* bytes of recv consumed by the parser */
    Buffer response; /* completed response head for the client */
    Buffer body;     /* backend body bytes, appended after the framing */
    Buffer pending;  /* streaming mode: body bytes the client socket took */
    int connected;
    int headers_done;
    int streaming;   /* 1 = body goes straight to client */
    int stream_with_length; /* streamed response carries Content-Length */
    int body_mode;    /* 0 = content-length, 1 = chunked, 2 = until EOF */
    uint64_t content_length, body_done;
    int chunk_state;  /* 0 = size line, 1 = data, 2 = data CRLF */
    uint64_t chunk_remaining;
    int eof;
    int status;        /* 0 = pending, >0 = HTTP status to report */
    int done;
    int client_keep_alive;
    Address address;   /* upstream address for pool/retry */
    Buffer req;        /* immutable request bytes for stale-connection retry */
    int from_pool;     /* current fd came from the keep-alive pool */
    int retried;       /* stale pooled connection already retried */
    int upstream_close;/* upstream asked for Connection: close */
    int pool_ok;       /* response ended cleanly; fd may be returned to pool */
    Buffer trailers;   /* HTTP/1-style upstream response trailers */
} Proxy;

static void proxy_destroy(Proxy *p) {
    if (p->fd >= 0) {
        if (p->pool_ok && !p->upstream_close)
            proxy_pool_put(p->fd, &p->address);
        else
            close(p->fd);
    }
    buffer_free(&p->send);
    buffer_free(&p->recv);
    buffer_free(&p->response);
    buffer_free(&p->body);
    buffer_free(&p->pending);
    buffer_free(&p->req);
    buffer_free(&p->trailers);
    free(p);
}

static int connect_backend(const Address *address) {
    Address resolved;
    const Address *a = address;
    if (!address) return -1;
    if (address->is_hostname) {
        if (resolver_lookup(address, &resolved) != 0) return -1;
        a = &resolved;
    }
    int fd, one = 1;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    memset(&addr, 0, sizeof(addr));
#ifndef _WIN32
    if (a->is_unix) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path, a->path, strlen(a->path) + 1);
        fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;
        if (connect(fd, (struct sockaddr *)&un, sizeof(un)) &&
            errno != EINPROGRESS && errno != EAGAIN) {
            close(fd);
            return -1;
        }
        return fd;
    }
#endif
    if (a->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&addr;
        a6->sin6_family = AF_INET6;
        memcpy(&a6->sin6_addr, a->v6, 16);
        a6->sin6_port = htons(a->port);
        addrlen = sizeof(*a6);
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&addr;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr, a->v4, 4);
        a4->sin_port = htons(a->port);
        addrlen = sizeof(*a4);
        fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    }
    if (fd < 0) return -1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (connect(fd, (struct sockaddr *)&addr, addrlen) && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

static void finish(Proxy *p, int status) {
    if (p->done) return;
    p->done = 1;
    if (status) {
        p->status = status;
        return;
    }
    p->status = 0;
    if (p->streaming) return; /* head and body were sent straight to client */
    /* Re-frame for the client: accurate Content-Length (the body is fully
     * buffered) plus the connection policy the client requested, then the
     * body bytes. */
    buffer_printf(&p->response, "Content-Length: %llu\r\n",
                  (unsigned long long)p->body_done);
    buffer_puts(&p->response,
                p->client_keep_alive ? "Connection: keep-alive\r\n"
                                     : "Connection: close\r\n");
    buffer_append(&p->response, "\r\n", 2);
    buffer_append(&p->response, p->body.data ? p->body.data : "",
                  p->body.len);
    buffer_free(&p->body);
}

/* Streaming mode: hand body bytes to the server's client sink as they
 * arrive. Returns 0 = all accepted, 1 = buffered (client queue full),
 * -1 = fatal (client gone); finish() has been called for -1. */
static int stream_to_client(Proxy *p, const char *data, size_t len) {
    if (p->pending.len) {
        if (buffer_append(&p->pending, data, len)) {
            finish(p, 502);
            return -1;
        }
        return 1;
    }
    while (len) {
        ssize_t w = p->client->write(p->client->ctx, data, len);
        if (w > 0) {
            data += (size_t)w;
            len -= (size_t)w;
            continue;
        }
        if (w == 0) break; /* client backpressure: retry on BEV_FLUSH */
        finish(p, 502);
        return -1;
    }
    if (len) {
        if (buffer_append(&p->pending, data, len)) {
            finish(p, 502);
            return -1;
        }
        return 1;
    }
    return 0;
}

/* Copy the backend status line verbatim, then the non-hop headers. Framing
 * headers are added by finish(). */
static void build_response_head(Proxy *p, const char *raw, size_t header_len) {
    const char *line_end = memchr(raw, '\n', header_len);
    size_t status_len = line_end ? (size_t)(line_end - raw) : header_len;
    HttpRequest probe;
    HttpHeaderIter iter;
    Slice name, value;
    memset(&probe, 0, sizeof(probe));
    probe.header_len = header_len;
    if (status_len && raw[status_len - 1] == '\r') status_len--;
    buffer_append(&p->response, raw, status_len);
    buffer_append(&p->response, "\r\n", 2);
    http_header_iter_init(&probe, raw, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (http_header_hop(name)) continue;
        if (slice_ieq(name, "content-length")) continue;
        if (slice_ieq(name, "transfer-encoding")) continue;
        buffer_append(&p->response, name.p, name.n);
        buffer_append(&p->response, ": ", 2);
        buffer_append(&p->response, value.p, value.n);
        buffer_append(&p->response, "\r\n", 2);
    }
}

static int parse_status(const char *raw, size_t header_len) {
    const char *sp1 = memchr(raw, ' ', header_len);
    if (!sp1 || (size_t)(sp1 - raw) + 4 > header_len) return 502;
    {
        const char *sp2 = memchr(sp1 + 1, ' ', header_len - (size_t)(sp1 - raw) - 1);
        size_t code_len = sp2 ? (size_t)(sp2 - sp1 - 1)
                              : header_len - (size_t)(sp1 - raw) - 2;
        unsigned code = 0;
        size_t i;
        if (code_len != 3) return 502;
        for (i = 0; i < 3; i++) {
            if (sp1[1 + i] < '0' || sp1[1 + i] > '9') return 502;
            code = code * 10 + (unsigned)(sp1[1 + i] - '0');
        }
        return (int)code;
    }
}

/* Consume a complete header block from recv; sets body framing. */
static void parse_headers(Proxy *p) {
    ptrdiff_t end = mf_header_end(p->recv.data, p->recv.len);
    if (end < 0) {
        if (p->recv.len > PROXY_MAX_HEADER) finish(p, 502);
        return;
    }
    if ((size_t)end > PROXY_MAX_HEADER) {
        finish(p, 502);
        return;
    }
    p->headers_done = 1;
    p->status = parse_status(p->recv.data, (size_t)end);
    {
        HttpRequest probe;
        HttpHeaderIter iter;
        Slice name, value;
        memset(&probe, 0, sizeof(probe));
        probe.header_len = (size_t)end;
        p->content_length = 0;
        p->body_mode = 2; /* default: response ends with the connection */
        p->stream_with_length = 0;
        p->upstream_close = 0;
        if (end >= 8 && memcmp(p->recv.data, "HTTP/1.0", 8) == 0)
            p->upstream_close = 1;
        http_header_iter_init(&probe, p->recv.data, &iter);
        while (http_header_next(&iter, &name, &value)) {
            if (slice_ieq(name, "connection")) {
                if (proxy_header_has_token(value, "close"))
                    p->upstream_close = 1;
                else if (proxy_header_has_token(value, "keep-alive"))
                    p->upstream_close = 0;
            } else if (slice_ieq(name, "content-length")) {
                uint64_t n = 0;
                size_t i;
                for (i = 0; i < value.n; i++) {
                    if (value.p[i] < '0' || value.p[i] > '9') { n = 0; break; }
                    n = n * 10 + (uint64_t)(value.p[i] - '0');
                }
                p->content_length = n;
                p->body_mode = 0;
            } else if (slice_ieq(name, "transfer-encoding") &&
                       slice_ieq(value, "chunked")) {
                p->body_mode = 1;
            } else if (slice_ieq(name, "content-type") &&
                       value.n >= 17 &&
                       !strncasecmp(value.p, "text/event-stream", 17)) {
                p->streaming = 1; /* LLM token stream: pass it through live */
            }
        }
    }
    if (!p->streaming && p->body_mode == 0 &&
        p->content_length > PROXY_STREAM_THRESHOLD) {
        /* Large fixed-length response: stream it instead of buffering the
         * whole body in memory. */
        p->streaming = 1;
        p->stream_with_length = 1;
    }
    build_response_head(p, p->recv.data, (size_t)end);
    if (p->streaming) {
        if (p->stream_with_length)
            buffer_printf(&p->response, "Content-Length: %llu\r\n",
                          (unsigned long long)p->content_length);
        buffer_puts(&p->response, "Connection: close\r\n\r\n");
        stream_to_client(p, p->response.data, p->response.len);
    }
    /* Consume the header block: everything after it is body (or the chunk
     * stream). pump_body() then works on a pure body buffer and decides
     * completion (including zero-length and EOF-delimited responses). */
    {
        size_t rem = p->recv.len - (size_t)end;
        if (rem) memmove(p->recv.data, p->recv.data + end, rem);
        p->recv.len = rem;
    }
}

/* Switch a buffered response to close-delimited streaming once its body
 * grows past the streaming threshold (chunked or EOF-delimited upstreams
 * without an upfront Content-Length). */
static int proxy_start_stream_late(Proxy *p) {
    if (p->streaming) return 0;
    if (buffer_puts(&p->response, "Connection: close\r\n\r\n")) {
        finish(p, 502);
        return -1;
    }
    p->streaming = 1;
    p->stream_with_length = 0;
    if (stream_to_client(p, p->response.data, p->response.len) < 0) {
        buffer_free(&p->response);
        return -1;
    }
    buffer_free(&p->response);
    if (p->body.len) {
        if (stream_to_client(p, p->body.data, p->body.len) < 0) {
            buffer_free(&p->body);
            return -1;
        }
        buffer_free(&p->body);
    }
    return 0;
}

/* Parse the next chunk-size line from recv[parsed..]. */
static int parse_chunk_line(Proxy *p) {
    const char *data = p->recv.data + p->parsed;
    size_t len = p->recv.len - p->parsed;
    size_t i = 0;
    uint64_t size = 0;
    while (i + 1 < len) {
        if (data[i] == '\r' && data[i + 1] == '\n') {
            size_t j;
            for (j = 0; j < i; j++) {
                unsigned char c = (unsigned char)data[j];
                unsigned digit;
                if (c == ';' || c == ' ') break; /* chunk extensions */
                if (c >= '0' && c <= '9') digit = (unsigned)(c - '0');
                else if (c >= 'a' && c <= 'f') digit = (unsigned)(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') digit = (unsigned)(c - 'A' + 10);
                else return -1;
                size = size * 16 + digit;
            }
            p->parsed += i + 2;
            p->chunk_remaining = size;
            return 1;
        }
        i++;
    }
    return 0;
}

/* Parse the chunked trailer section after the terminal 0-size chunk into
 * HTTP/1-style lines. Returns 1 complete, 0 need more input, -1 malformed. */
static int parse_chunk_trailers(Proxy *p) {
    for (;;) {
        size_t avail = p->recv.len - p->parsed;
        const char *start = p->recv.data + p->parsed;
        const char *nl;
        size_t linelen, k;
        if (avail == 0) return 0;
        nl = memchr(start, '\n', avail);
        if (!nl) {
            if (p->trailers.len + avail > PROXY_MAX_HEADER) return -1;
            return 0;
        }
        linelen = (size_t)(nl - start);
        p->parsed += linelen + 1;
        if (linelen && start[linelen - 1] == '\r') linelen--;
        if (linelen == 0) return 1;
        {
            const char *colon = memchr(start, ':', linelen);
            if (!colon || colon == start) return -1;
            for (k = 0; k < (size_t)(colon - start); k++) {
                unsigned char ch = (unsigned char)start[k];
                if (ch <= 0x20 || ch >= 0x7f) return -1;
            }
        }
        if (p->trailers.len + linelen + 2 > PROXY_MAX_HEADER) return -1;
        if (buffer_append(&p->trailers, start, linelen) ||
            buffer_append(&p->trailers, "\r\n", 2))
            return -1;
    }
}

/* Returns 1 if no more body input will be consumed until a flush. */
static void pump_body(Proxy *p) {
    if (p->done) return;
    /* Streaming backpressure: bytes in p->pending still belong to the
     * client sink. Do not feed it new body bytes until BEV_FLUSH drains
     * them; p->recv holds whatever already arrived for the next pump. */
    if (p->streaming && p->pending.len) return;
    if (p->body_mode == 0) {
        uint64_t want = p->content_length - p->body_done;
        size_t avail = p->recv.len - p->parsed;
        size_t take = avail < want ? avail : (size_t)want;
        int extra = avail > take;
        if (take) {
            if (p->streaming) {
                if (stream_to_client(p, p->recv.data + p->parsed, take) < 0)
                    return;
            } else {
                buffer_append(&p->body, p->recv.data + p->parsed, take);
            }
            p->body_done += take;
        }
        p->parsed = 0;
        p->recv.len = 0;
        if (p->body_done >= p->content_length) {
            if (!extra && !p->upstream_close && !p->streaming)
                p->pool_ok = 1;
            finish(p, 0);
        } else if (p->eof) {
            finish(p, 502);
        }
    } else if (p->body_mode == 1) {
        int blocked = 0;
        for (;;) {
            if (p->chunk_state == 0) {
                int r = parse_chunk_line(p);
                if (r < 0) { finish(p, 502); return; }
                if (!r) break;
                if (!p->chunk_remaining) {
                    p->chunk_state = 3;
                    continue;
                }
                p->chunk_state = 1;
            } else if (p->chunk_state == 1) {
                uint64_t want = p->chunk_remaining;
                size_t avail = p->recv.len - p->parsed;
                size_t take = avail < want ? avail : (size_t)want;
                if (take) {
                    int buffered = 0;
                    if (p->streaming) {
                        int sr = stream_to_client(p, p->recv.data + p->parsed,
                                                  take);
                        if (sr < 0)
                            return;
                        buffered = sr;
                    } else {
                        if (buffer_append(&p->body, p->recv.data + p->parsed,
                                          take)) {
                            finish(p, 502);
                            return;
                        }
                        if (p->body.len > PROXY_STREAM_THRESHOLD) {
                            if (proxy_start_stream_late(p) < 0) return;
                            buffered = p->pending.len ? 1 : 0;
                        }
                    }
                    p->body_done += take;
                    p->chunk_remaining -= take;
                    p->parsed += take;
                    if (buffered) {
                        /* Keep chunk state accurate, then stop consuming
                         * even at a chunk boundary: pending bytes must
                         * reach the client before any newer chunk bytes. */
                        if (!p->chunk_remaining) p->chunk_state = 2;
                        blocked = 1;
                        break;
                    }
                }
                if (!p->chunk_remaining) p->chunk_state = 2;
                else break;
            } else if (p->chunk_state == 2) {
                /* skip the data chunk's CRLF */
                if (p->recv.len - p->parsed < 2) break;
                if (p->recv.data[p->parsed] != '\r' ||
                    p->recv.data[p->parsed + 1] != '\n') {
                    finish(p, 502);
                    return;
                }
                p->parsed += 2;
                p->chunk_state = 0;
            } else { /* chunk_state == 3: trailer section after last chunk */
                int tr = parse_chunk_trailers(p);
                if (tr < 0) { finish(p, 502); return; }
                if (!tr) break;
                {
                    int clean = (p->recv.len == p->parsed);
                    p->parsed = 0;
                    p->recv.len = 0;
                    if (clean && !p->upstream_close && !p->streaming)
                        p->pool_ok = 1;
                }
                finish(p, 0);
                return;
            }
        }
        p->recv.len -= p->parsed;
        if (p->recv.len) memmove(p->recv.data, p->recv.data + p->parsed, p->recv.len);
        p->parsed = 0;
        /* EOF only means truncation once every buffered byte has been
         * consumed. While blocked on client backpressure the remaining
         * chunk bytes (and possibly the terminal chunk) are still in recv. */
        if (p->eof && !blocked) finish(p, 502);
    } else { /* body_mode == 2: body runs until the backend closes */
        size_t avail = p->recv.len - p->parsed;
        if (p->streaming) {
            if (stream_to_client(p, p->recv.data + p->parsed, avail) < 0)
                return;
        } else {
            if (avail && buffer_append(&p->body, p->recv.data + p->parsed,
                                       avail)) {
                finish(p, 502);
                return;
            }
            if (p->body.len > PROXY_STREAM_THRESHOLD) {
                if (proxy_start_stream_late(p) < 0) return;
            }
        }
        p->parsed = 0;
        p->recv.len = 0;
        if (p->eof) finish(p, 0);
    }
}

static int proxy_want(const Backend *b);
static int proxy_event(Backend *b, int event);
static const Buffer *proxy_response(const Backend *b);
static int proxy_status(const Backend *b);
static int proxy_fd(const Backend *b);
static void proxy_free(Backend *b);
static int proxy_streams(const Backend *b);
static int proxy_client_blocked(const Backend *b);
static int proxy_finished(const Backend *b);
static const Buffer *proxy_resp_trailers(const Backend *b);

static const BackendOps proxy_ops = {
    proxy_want, proxy_event, proxy_response, proxy_status, proxy_fd,
    proxy_free, proxy_streams, proxy_client_blocked, proxy_finished,
    proxy_resp_trailers
};

/* Formats the upstream address for the rewritten Host header. */
static void proxy_upstream_host(const Address *a, char *out, size_t cap) {
    char ip[INET6_ADDRSTRLEN];
    if (!a) { snprintf(out, cap, "localhost"); return; }
    if (a->is_unix) { snprintf(out, cap, "localhost"); return; }
    if (a->is_hostname) {
        snprintf(out, cap, "%.100s:%u", a->host, (unsigned)a->port);
        return;
    }
    if (a->ipv6) {
        if (inet_ntop(AF_INET6, a->v6, ip, sizeof(ip)))
            snprintf(out, cap, "[%s]:%u", ip, (unsigned)a->port);
        else
            snprintf(out, cap, "[::1]:%u", (unsigned)a->port);
    } else {
        if (inet_ntop(AF_INET, a->v4, ip, sizeof(ip)))
            snprintf(out, cap, "%s:%u", ip, (unsigned)a->port);
        else
            snprintf(out, cap, "127.0.0.1:%u", (unsigned)a->port);
    }
}

Backend *backend_create_proxy(const Route *route,
                              const HttpRequest *request,
                              const char *raw_headers,
                              const char *client_addr,
                              const char *server_addr, uint16_t server_port,
                              const char *decoded_path,
                              const MfClient *client) {
    Proxy *p = calloc(1, sizeof(Proxy));
    HttpHeaderIter iter;
    Slice name, value;
    Buffer xff = {0};
    char upstream_host[128];
    (void)server_port; (void)decoded_path;
    if (!p || !client) { free(p); return NULL; }
    p->ops = &proxy_ops;
    p->fd = -1;
    p->client = client;
    p->status = 502;
    p->client_keep_alive = request->keep_alive;
    p->address = route->address;

    /* Request line + filtered headers + body (with chunked framing when
     * trailers must be forwarded to the upstream HTTP/1.1 backend). */
    int fwd_trailers = (request->trailers.n > 0 && request->trailers.p != NULL);
    int saw_cl = 0;
    proxy_upstream_host(&route->address, upstream_host, sizeof(upstream_host));
    buffer_printf(&p->send, "%.*s %.*s HTTP/1.1\r\n",
                  (int)request->method.n, request->method.p,
                  (int)request->target.n, request->target.p);
    http_header_iter_init(request, raw_headers, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (http_header_hop(name)) continue;
        if (slice_ieq(name, "expect")) continue; /* Minnow satisfied 100-continue */
        if (slice_ieq(name, "host")) continue; /* rewritten below */
        if (slice_ieq(name, "x-forwarded-for")) {
            if (value.n) {
                if (xff.len) buffer_puts(&xff, ", ");
                buffer_append(&xff, value.p, value.n);
            }
            continue;
        }
        if (slice_ieq(name, "x-forwarded-host") ||
            slice_ieq(name, "x-real-ip") ||
            slice_ieq(name, "x-forwarded-for-server")) continue;
        if (fwd_trailers && (slice_ieq(name, "content-length") ||
                             slice_ieq(name, "trailer"))) continue;
        if (slice_ieq(name, "content-length")) saw_cl = 1;
        buffer_append(&p->send, name.p, name.n);
        buffer_append(&p->send, ": ", 2);
        buffer_append(&p->send, value.p, value.n);
        buffer_append(&p->send, "\r\n", 2);
    }
    /* Standard forwarding headers: rewrite Host to the upstream authority,
     * preserve the original Host in X-Forwarded-Host, chain the client IP in
     * X-Forwarded-For, and expose both the peer and local server addresses. */
    buffer_printf(&p->send, "Host: %s\r\n", upstream_host);
    if (request->host.n && request->host.p)
        buffer_printf(&p->send, "X-Forwarded-Host: %.*s\r\n",
                      (int)request->host.n, request->host.p);
    if (client_addr && client_addr[0]) {
        buffer_printf(&p->send, "X-Real-IP: %s\r\n", client_addr);
        if (xff.len)
            buffer_printf(&p->send, "X-Forwarded-For: %.*s, %s\r\n",
                          (int)xff.len, xff.data, client_addr);
        else
            buffer_printf(&p->send, "X-Forwarded-For: %s\r\n", client_addr);
    } else if (xff.len) {
        buffer_printf(&p->send, "X-Forwarded-For: %.*s\r\n",
                      (int)xff.len, xff.data);
    }
    if (server_addr && server_addr[0])
        buffer_printf(&p->send, "X-Forwarded-For-Server: %s\r\n",
                      server_addr);
    buffer_free(&xff);
    if (fwd_trailers) {
        /* Emit "Trailer:" names derived from trailer block lines. */
        const char *tp = request->trailers.p, *tend = tp + request->trailers.n;
        Buffer names = {0};
        buffer_puts(&p->send, "transfer-encoding: chunked\r\nTrailer: ");
        while (tp < tend) {
            const char *nl = memchr(tp, '\n', (size_t)(tend - tp));
            const char *colon = memchr(tp, ':', nl ? (size_t)(nl - tp) : (size_t)(tend - tp));
            size_t len = nl ? (size_t)(nl - tp) : (size_t)(tend - tp);
            if (colon && colon > tp) {
                if (names.len) buffer_puts(&names, ", ");
                buffer_append(&names, tp, (size_t)(colon - tp));
            }
            tp += len + (nl ? 1 : 0);
        }
        if (names.len) buffer_append(&p->send, names.data, names.len);
        buffer_free(&names);
        buffer_puts(&p->send, "\r\n");
    }
    if (!fwd_trailers && !saw_cl && (request->body_len || request->chunked))
        buffer_printf(&p->send, "Content-Length: %zu\r\n", request->body_len);
    buffer_puts(&p->send, "Connection: keep-alive\r\n\r\n");
    if (fwd_trailers) {
        if (request->body_len) {
            buffer_printf(&p->send, "%zx\r\n", request->body_len);
            buffer_append(&p->send, request->body, request->body_len);
            buffer_puts(&p->send, "\r\n");
        }
        buffer_puts(&p->send, "0\r\n");
        buffer_append(&p->send, request->trailers.p, request->trailers.n);
        buffer_puts(&p->send, "\r\n");
    } else if (request->body_len) {
        buffer_append(&p->send, request->body, request->body_len);
    }

    if (buffer_append(&p->req, p->send.data ? p->send.data : "", p->send.len)) {
        proxy_destroy(p);
        return NULL;
    }
    p->fd = proxy_pool_get(&route->address);
    if (p->fd >= 0) {
        p->from_pool = 1;
        p->connected = 1;
    } else {
        p->fd = connect_backend(&route->address);
        if (p->fd < 0) {
            proxy_destroy(p);
            return NULL;
        }
    }
    return (Backend *)p;
}

static int proxy_try_retry(Proxy *p) {
    if (p->retried || !p->from_pool || p->streaming) return -1;
    p->retried = 1;
    if (p->fd >= 0) close(p->fd);
    p->fd = connect_backend(&p->address);
    if (p->fd < 0) { p->fd = -1; return -1; }
    p->connected = 0;
    p->headers_done = 0;
    p->parsed = 0;
    p->recv.len = 0;
    if (p->recv.data) p->recv.data[0] = 0;
    buffer_free(&p->body);
    buffer_free(&p->response);
    buffer_free(&p->pending);
    buffer_free(&p->trailers);
    p->body_done = 0;
    p->content_length = 0;
    p->body_mode = 2;
    p->chunk_state = 0;
    p->chunk_remaining = 0;
    p->eof = 0;
    p->status = 502;
    p->done = 0;
    p->streaming = 0;
    p->stream_with_length = 0;
    p->upstream_close = 0;
    p->pool_ok = 0;
    p->send.len = 0;
    if (p->req.data && buffer_append(&p->send, p->req.data, p->req.len))
        return -1;
    p->from_pool = 0;
    return 0;
}

static int proxy_want(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    if (p->done) return 0;
    if (p->send.len) return BEV_WRITE;
    /* Streaming backpressure: hold off reading the backend while the
     * client socket still owes us a flush. */
    if (p->streaming && p->pending.len) return 0;
    return BEV_READ;
}

static int proxy_result(const Proxy *p) {
    if (p->streaming) return 1; /* response already started: close/drain */
    return p->status ? -1 : 1;
}

static int proxy_event(Backend *b, int event) {
    Proxy *p = (Proxy *)b;
    if (event == BEV_TIMEOUT) {
        if (p->done) return proxy_result(p);
        finish(p, 504);
        return proxy_result(p);
    }
    if (event == BEV_FLUSH) {
        /* The client sink became writable again: drain the pending body
         * bytes. Must run even after finish() flagged the response done
         * (e.g. the backend hit EOF while the client was still blocked). */
        size_t off = 0;
        while (off < p->pending.len) {
            ssize_t w = p->client->write(p->client->ctx,
                                         p->pending.data + off,
                                         p->pending.len - off);
            if (w > 0) {
                off += (size_t)w;
                continue;
            }
            if (w == 0) break;
            finish(p, 502);
            return proxy_result(p);
        }
        if (off) {
            memmove(p->pending.data, p->pending.data + off,
                    p->pending.len - off);
            p->pending.len -= off;
        }
        if (p->pending.len) return 0; /* still blocked on the client */
        if (!p->done) {
            /* Resume parsing any body bytes already read into p->recv;
             * the backend may have nothing further to send. */
            pump_body(p);
            if (p->done) return proxy_result(p);
            return 0;
        }
        return proxy_result(p);
    }
    if (p->done) return proxy_result(p);
    if (event == BEV_WRITE) {
        if (!p->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                if (proxy_try_retry(p) == 0) return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
            p->connected = 1;
        }
        while (p->send.len) {
            ssize_t n = write(p->fd, p->send.data, p->send.len);
            if (n > 0) {
                memmove(p->send.data, p->send.data + n, p->send.len - (size_t)n);
                p->send.len -= (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0; /* socket full; wait for EPOLLOUT */
            } else {
                if (!p->headers_done && proxy_try_retry(p) == 0)
                    return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
        }
        return 0;
    }
    /* BEV_READ: read incrementally and pump the parser as bytes arrive.
     * Streaming responses stop reading while the client sink is blocked,
     * so backpressure reaches the backend and memory stays bounded. */
    if (p->streaming && p->pending.len) return 0;
    for (;;) {
        ssize_t n;
        if (buffer_reserve(&p->recv, 16384)) {
            finish(p, 502);
            return proxy_result(p);
        }
        n = read(p->fd, p->recv.data + p->recv.len, p->recv.cap - p->recv.len - 1);
        if (n > 0) {
            p->recv.len += (size_t)n;
            p->recv.data[p->recv.len] = 0;
            if (!p->headers_done) parse_headers(p);
            if (p->done) return proxy_result(p);
            if (p->headers_done) pump_body(p);
            if (p->done) return proxy_result(p);
            if (p->streaming && p->pending.len) return 0;
            continue;
        }
        if (n == 0) {
            p->eof = 1;
            if (!p->headers_done) {
                if (proxy_try_retry(p) == 0) return BEV_RECONNECT;
                finish(p, 502);
                return proxy_result(p);
            }
            pump_body(p);
            if (p->done) return proxy_result(p);
            if (p->streaming && p->pending.len) return 0;
            finish(p, 502);
            return proxy_result(p);
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (!p->headers_done && proxy_try_retry(p) == 0) return BEV_RECONNECT;
        finish(p, 502);
        return proxy_result(p);
    }
    return 0;
}

static const Buffer *proxy_response(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return p->done && !p->status && !p->streaming ? &p->response : NULL;
}

static int proxy_status(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return p->status ? p->status : 502;
}

static int proxy_fd(const Backend *b) {
    return ((const Proxy *)b)->fd;
}

static void proxy_free(Backend *b) {
    if (b) proxy_destroy((Proxy *)b);
}

static int proxy_streams(const Backend *b) {
    return ((const Proxy *)b)->streaming;
}

static int proxy_client_blocked(const Backend *b) {
    return ((const Proxy *)b)->pending.len ? 1 : 0;
}

static int proxy_finished(const Backend *b) {
    return ((const Proxy *)b)->done;
}

static const Buffer *proxy_resp_trailers(const Backend *b) {
    const Proxy *p = (const Proxy *)b;
    return (p && p->trailers.len) ? &p->trailers : NULL;
}