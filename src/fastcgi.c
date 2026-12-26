/* FastCGI backend (php-cgi, fcgiwrap, ...).
 *
 * Speaks the FastCGI responder protocol: BEGIN_REQUEST, PARAMS, STDIN
 * (request body), then collects STDOUT records into the client response.
 * STDERR is discarded. Upstream connections are pooled per worker and
 * reused with FCGI_KEEP_CONN; small responses are buffered and re-framed
 * with an accurate Content-Length, while large responses stream to the
 * client with backpressure.
 */
#include "backend.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/un.h>
#include "resolver.h"
#endif

/* Record type values per the FastCGI spec / official SDK (fcgi.h). */
#define FCGI_BEGIN_REQUEST 1
#define FCGI_ABORT_REQUEST 2
#define FCGI_END_REQUEST 3
#define FCGI_PARAMS 4
#define FCGI_STDIN 5
#define FCGI_STDOUT 6
#define FCGI_STDERR 7
#define FCGI_RES 1
#define FCGI_KEEP_CONN 1

/* Responses above this size (or without a Content-Length that grow past it)
 * are streamed to the client instead of being buffered in memory. */
#define FCGI_STREAM_THRESHOLD (256u * 1024u)
#define FCGI_MAX_HEADER (64u * 1024u)
#define FCGI_MAX_RECV (128u * 1024u)
#define FCGI_POOL_MAX 32
#define FCGI_POOL_IDLE_MS 30000ull

typedef struct {
    int fd;
    Address addr;
    uint64_t last_ms;
} FcgiPoolEntry;

static FcgiPoolEntry fcgi_pool[FCGI_POOL_MAX];
static unsigned fcgi_pool_count;

static uint64_t fcgi_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

static void fcgi_pool_drop(unsigned i) {
    if (i >= fcgi_pool_count) return;
    if (fcgi_pool[i].fd >= 0) close(fcgi_pool[i].fd);
    fcgi_pool[i] = fcgi_pool[--fcgi_pool_count];
}

static void fcgi_pool_prune(uint64_t now) {
    unsigned i = 0;
    while (i < fcgi_pool_count) {
        if (now - fcgi_pool[i].last_ms > FCGI_POOL_IDLE_MS)
            fcgi_pool_drop(i);
        else
            i++;
    }
}

static int fcgi_pool_get(const Address *addr) {
    uint64_t now = fcgi_now_ms();
    unsigned i = 0;
    while (i < fcgi_pool_count) {
        if (now - fcgi_pool[i].last_ms > FCGI_POOL_IDLE_MS) {
            fcgi_pool_drop(i);
            continue;
        }
        if (address_equal(&fcgi_pool[i].addr, addr)) {
            int fd = fcgi_pool[i].fd;
            fcgi_pool[i] = fcgi_pool[--fcgi_pool_count];
            return fd;
        }
        i++;
    }
    return -1;
}

static void fcgi_pool_put(int fd, const Address *addr) {
    uint64_t now = fcgi_now_ms();
    unsigned i;
    if (fd < 0) return;
    fcgi_pool_prune(now);
    if (fcgi_pool_count >= FCGI_POOL_MAX) {
        unsigned oldest = 0;
        for (i = 1; i < fcgi_pool_count; i++)
            if (fcgi_pool[i].last_ms < fcgi_pool[oldest].last_ms)
                oldest = i;
        fcgi_pool_drop(oldest);
    }
    fcgi_pool[fcgi_pool_count].fd = fd;
    fcgi_pool[fcgi_pool_count].addr = *addr;
    fcgi_pool[fcgi_pool_count].last_ms = now;
    fcgi_pool_count++;
}

typedef struct FastCGI {
    const BackendOps *ops;
    int fd;
    const MfClient *client; /* server-owned client sink (plain or TLS) */
    Buffer send;      /* protocol bytes not yet written */
    Buffer req;       /* immutable request bytes for stale-fd retry */
    Buffer recv;      /* raw protocol bytes not yet consumed */
    Buffer response;  /* app STDOUT bytes while buffering; framed response */
    Buffer pending;   /* streaming bytes waiting for the client sink */
    Address address;
    uint64_t content_length;
    uint64_t body_done; /* app body bytes seen after the header block */
    size_t header_len;  /* app header block length incl. final CRLFCRLF */
    int connected;
    int eof;
    int status;
    int done;
    int client_keep_alive;
    int headers_done;
    int streaming;
    int stream_has_cl;
    int stream_mismatch;
    int app_has_cl;
    int is_head;
    int from_pool;
    int retried;
    int pool_ok;
} FastCGI;

static void fcgi_destroy(FastCGI *f) {
    if (f->fd >= 0) {
        if (f->pool_ok)
            fcgi_pool_put(f->fd, &f->address);
        else
            close(f->fd);
    }
    buffer_free(&f->send);
    buffer_free(&f->req);
    buffer_free(&f->recv);
    buffer_free(&f->response);
    buffer_free(&f->pending);
    free(f);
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

static void fcgi_record(Buffer *out, uint8_t type, const void *content, size_t len) {
    uint8_t hdr[8];
    hdr[0] = 1; /* version */
    hdr[1] = type;
    hdr[2] = 0; hdr[3] = 1; /* request id 1, big endian */
    hdr[4] = (uint8_t)(len >> 8);
    hdr[5] = (uint8_t)len;
    hdr[6] = 0; /* padding length */
    hdr[7] = 0; /* reserved */
    buffer_append(out, hdr, 8);
    if (len) buffer_append(out, content, len);
}

/* FastCGI name-value length encoding: <128 is one byte, otherwise a
 * 4-byte big-endian length with the high bit of the first byte set.
 * NOTE: php-fpm/libfcgi wire layout puts both lengths back-to-back:
 * [nl][vl][name][value] — see put_pair(). */
static void put_nvlen(Buffer *b, size_t len) {
    uint8_t bytes[4];
    if (len < 128) {
        bytes[0] = (uint8_t)len;
        buffer_append(b, bytes, 1);
    } else {
        bytes[0] = (uint8_t)((len >> 24) & 0x7f) | 0x80;
        bytes[1] = (uint8_t)(len >> 16);
        bytes[2] = (uint8_t)(len >> 8);
        bytes[3] = (uint8_t)len;
        buffer_append(b, bytes, 4);
    }
}

static void put_pair(Buffer *b, const char *name, const char *value, size_t vlen) {
    size_t nlen = name ? strlen(name) : 0;
    put_nvlen(b, nlen);
    put_nvlen(b, vlen);
    if (nlen) buffer_append(b, name, nlen);
    if (vlen) buffer_append(b, value, vlen);
}

static void put_pair_str(Buffer *b, const char *name, const char *value) {
    put_pair(b, name, value, value ? strlen(value) : 0);
}

static void put_pair_num(Buffer *b, const char *name, uint64_t value) {
    char text[32];
    int n = snprintf(text, sizeof(text), "%llu", (unsigned long long)value);
    put_pair(b, name, text, (size_t)(n > 0 ? n : 0));
}

static void build_request(FastCGI *f, const HttpRequest *request,
                          const char *raw_headers,
                          const char *client_addr, uint16_t server_port,
                          const char *decoded_path, const Route *route) {
    Buffer params = {0};
    uint8_t begin[8];
    size_t i;
    const char *script = route->script[0] ? route->script : decoded_path;

    /* BEGIN_REQUEST content: role (2 bytes BE) = FCGI_RES, flags =
     * FCGI_KEEP_CONN, then 5 reserved bytes. */
    memset(begin, 0, sizeof(begin));
    begin[1] = FCGI_RES;
    begin[2] = FCGI_KEEP_CONN;
    fcgi_record(&f->send, FCGI_BEGIN_REQUEST, begin, 8);

    /* PARAMS: the CGI environment a script would expect. */
    put_pair_str(&params, "GATEWAY_INTERFACE", "FastCGI/1.0");
    put_pair(&params, "REQUEST_METHOD", request->method.p, request->method.n);
    put_pair(&params, "REQUEST_URI", request->target.p, request->target.n);
    {
        const char *q = request->target.n
            ? memchr(request->target.p, '?', request->target.n) : NULL;
        if (q)
            put_pair(&params, "QUERY_STRING", q + 1,
                     request->target.n - (size_t)(q - request->target.p) - 1);
        else
            put_pair(&params, "QUERY_STRING", "", 0);
    }
    put_pair_str(&params, "SCRIPT_FILENAME", script);
    put_pair_str(&params, "SCRIPT_NAME", decoded_path);
    put_pair(&params, "CONTENT_TYPE", request->content_type.p,
             request->content_type.n);
    put_pair_num(&params, "CONTENT_LENGTH", request->body_len);
    put_pair_str(&params, "REMOTE_ADDR", client_addr);
    put_pair_num(&params, "SERVER_PORT", server_port);
    put_pair_str(&params, "SERVER_SOFTWARE", "Minnow/" MF_VERSION);

    /* Forward every client header as an HTTP_* CGI parameter (Cookie,
     * User-Agent, Host, Referer, ...) so apps can see them. Content-Type
     * and Content-Length already travel as CONTENT_TYPE/CONTENT_LENGTH. */
    if (raw_headers) {
        HttpHeaderIter iter;
        Slice name, value;
        char uname[256];
        http_header_iter_init(request, raw_headers, &iter);
        while (http_header_next(&iter, &name, &value)) {
            size_t j;
            if (name.n + 5 > sizeof(uname)) continue;
            if (slice_ieq(name, "Content-Type") ||
                slice_ieq(name, "Content-Length")) continue;
            uname[0] = 'H'; uname[1] = 'T'; uname[2] = 'T'; uname[3] = 'P';
            uname[4] = '_';
            for (j = 0; j < name.n; j++) {
                char c = name.p[j];
                if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
                else if (c == '-') c = '_';
                uname[5 + j] = c;
            }
            uname[5 + name.n] = '\0';
            put_pair(&params, uname, value.p, value.n);
        }
    }

    /* Split the parameter block into <=64KiB records, then terminate it. */
    for (i = 0; i < params.len; i += 65535) {
        size_t chunk = params.len - i < 65535 ? params.len - i : 65535;
        fcgi_record(&f->send, FCGI_PARAMS, params.data + i, chunk);
    }
    buffer_free(&params);
    fcgi_record(&f->send, FCGI_PARAMS, NULL, 0);

    /* Request body as STDIN records, then the end-of-input marker. */
    for (i = 0; i < request->body_len; i += 65535) {
        size_t chunk = request->body_len - i < 65535 ? request->body_len - i : 65535;
        fcgi_record(&f->send, FCGI_STDIN, request->body + i, chunk);
    }
    fcgi_record(&f->send, FCGI_STDIN, NULL, 0);
}

/* ---------- response framing ---------- */

/* Iterate CRLF-delimited lines inside an app header block [0, hdr_end). */
static int fcgi_next_line(const char *data, size_t hdr_end, size_t *pos,
                          const char **line, size_t *line_len) {
    size_t i;
    if (*pos >= hdr_end) return 0;
    for (i = *pos; i + 1 < hdr_end; i++) {
        if (data[i] == '\r' && data[i + 1] == '\n') {
            *line = data + *pos;
            *line_len = i - *pos;
            *pos = i + 2;
            return 1;
        }
    }
    *line = data + *pos;
    *line_len = hdr_end - *pos;
    *pos = hdr_end;
    return 1;
}

static int fcgi_parse_u64(const char *s, size_t n, uint64_t *out) {
    uint64_t v = 0;
    size_t i;
    if (!n) return -1;
    for (i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i];
        if (c < '0' || c > '9') return -1;
        if (v > (UINT64_MAX - (c - '0')) / 10) return -1;
        v = v * 10 + (c - '0');
    }
    *out = v;
    return 0;
}

/* Build an HTTP/1.1 response head from the app's CGI-style header block
 * stored at the front of f->response. In streaming mode hop-by-hop headers
 * are dropped and Connection: close is emitted (with CL when known). */
static int fcgi_build_head(FastCGI *f, int streaming, int with_cl, uint64_t cl,
                           Buffer *out) {
    const char *data = f->response.data;
    size_t hdr_end = f->header_len >= 4 ? f->header_len - 4 : 0;
    size_t pos = 0, line_len = 0;
    const char *line = NULL;
    int first = 1, have_status_line = 0;

    while (fcgi_next_line(data, hdr_end, &pos, &line, &line_len)) {
        if (first) {
            first = 0;
            if (line_len >= 7 && !strncasecmp(line, "status:", 7)) {
                const char *v = line + 7;
                size_t vl = line_len - 7;
                while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
                while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
                buffer_puts(out, "HTTP/1.1 ");
                if (vl) buffer_append(out, v, vl);
                else buffer_puts(out, "200 OK");
                buffer_puts(out, "\r\n");
                have_status_line = 1;
                continue;
            }
            if (line_len >= 5 && !memcmp(line, "HTTP/", 5)) {
                buffer_append(out, line, line_len);
                buffer_puts(out, "\r\n");
                have_status_line = 1;
                continue;
            }
            buffer_puts(out, "HTTP/1.1 200 OK\r\n");
        }
        {
            const char *colon = memchr(line, ':', line_len);
            if (!colon) continue;
            Slice name = {line, (size_t)(colon - line)};
            if (http_header_hop(name) || slice_ieq(name, "content-length"))
                continue;
            buffer_append(out, line, line_len);
            buffer_puts(out, "\r\n");
        }
    }
    if (!have_status_line && !hdr_end)
        buffer_puts(out, "HTTP/1.1 200 OK\r\n");
    if (streaming) {
        if (with_cl)
            buffer_printf(out, "Content-Length: %llu\r\n",
                          (unsigned long long)cl);
        buffer_puts(out, "Connection: close\r\n");
    } else {
        buffer_puts(out, "Connection: ");
        buffer_puts(out, f->client_keep_alive ? "keep-alive" : "close");
        buffer_puts(out, "\r\n");
        buffer_printf(out, "Content-Length: %llu\r\n",
                      (unsigned long long)cl);
    }
    if (buffer_puts(out, "\r\n")) return -1;
    return 0;
}

static void fcgi_fail(FastCGI *f, int status) {
    if (f->done) return;
    f->status = status;
    f->done = 1;
    f->pool_ok = 0;
}

static int fcgi_result(const FastCGI *f) {
    if (f->streaming) return 1; /* response already started: close/drain */
    return f->status ? -1 : 1;
}

/* Queue bytes to the client sink. Returns 0 fully accepted, 1 buffered in
 * pending (backpressure), -1 fatal (f->done set). */
static int fcgi_client_sink(FastCGI *f, const char *data, size_t len) {
    if (!len) return 0;
    if (!f->client) {
        fcgi_fail(f, 502);
        return -1;
    }
    if (f->pending.len) {
        if (buffer_append(&f->pending, data, len)) {
            fcgi_fail(f, 502);
            return -1;
        }
        return 1;
    }
    while (len) {
        ssize_t w = f->client->write(f->client->ctx, data, len);
        if (w > 0) {
            data += (size_t)w;
            len -= (size_t)w;
            continue;
        }
        if (w == 0) break;
        fcgi_fail(f, 502);
        return -1;
    }
    if (len) {
        if (buffer_append(&f->pending, data, len)) {
            fcgi_fail(f, 502);
            return -1;
        }
        return 1;
    }
    return 0;
}

static void fcgi_stream_body(FastCGI *f, const char *data, size_t len) {
    if (!len || f->done) return;
    if (f->stream_has_cl) {
        size_t take = 0;
        if (f->body_done < f->content_length) {
            uint64_t rem = f->content_length - f->body_done;
            take = len < rem ? len : (size_t)rem;
        }
        if (take < len) f->stream_mismatch = 1;
        if (take) fcgi_client_sink(f, data, take);
        f->body_done += len;
    } else {
        fcgi_client_sink(f, data, len);
        f->body_done += len;
    }
}

/* Switch a buffered response to streaming mode. Any body bytes already in
 * response are emitted after the head; with_cl is used when the app supplied
 * a large fixed Content-Length. */
static void fcgi_start_stream(FastCGI *f, int with_cl, uint64_t cl) {
    Buffer head = {0};
    size_t body_off = f->header_len;
    size_t avail = f->response.len > body_off
                       ? f->response.len - body_off : 0;
    if (fcgi_build_head(f, 1, with_cl, cl, &head)) {
        buffer_free(&head);
        fcgi_fail(f, 502);
        return;
    }
    f->streaming = 1;
    f->stream_has_cl = with_cl;
    f->content_length = cl;
    f->body_done = 0;
    f->stream_mismatch = 0;
    if (fcgi_client_sink(f, head.data, head.len) < 0) {
        buffer_free(&head);
        return;
    }
    buffer_free(&head);
    if (avail) fcgi_stream_body(f, f->response.data + body_off, avail);
    buffer_free(&f->response);
}

/* Parse the app header block once complete and choose buffering/streaming. */
static void fcgi_parse_headers(FastCGI *f, size_t hdr_total) {
    const char *data = f->response.data;
    size_t hdr_end = hdr_total - 4;
    size_t pos = 0, line_len = 0;
    const char *line = NULL;
    int app_has_cl = 0, first = 1;
    uint64_t app_cl = 0;

    while (fcgi_next_line(data, hdr_end, &pos, &line, &line_len)) {
        const char *colon;
        if (first) {
            first = 0;
            if ((line_len >= 7 && !strncasecmp(line, "status:", 7)) ||
                (line_len >= 5 && !memcmp(line, "HTTP/", 5)))
                continue;
        }
        colon = memchr(line, ':', line_len);
        if (!colon) continue;
        {
            Slice name = {line, (size_t)(colon - line)};
            const char *v = colon + 1;
            size_t vl = line_len - (size_t)(colon - line) - 1;
            if (!slice_ieq(name, "content-length")) continue;
            while (vl && (*v == ' ' || *v == '\t')) { v++; vl--; }
            while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
            if (fcgi_parse_u64(v, vl, &app_cl) == 0) app_has_cl = 1;
        }
    }
    f->headers_done = 1;
    f->header_len = hdr_total;
    f->app_has_cl = app_has_cl;
    f->content_length = app_has_cl ? app_cl : 0;
    {
        size_t avail = f->response.len - hdr_total;
        if (!f->is_head && app_has_cl && app_cl > FCGI_STREAM_THRESHOLD) {
            fcgi_start_stream(f, 1, app_cl);
            return;
        }
        if (!f->is_head && !app_has_cl && avail > FCGI_STREAM_THRESHOLD) {
            fcgi_start_stream(f, 0, 0);
            return;
        }
        f->body_done = avail;
    }
}

static void fcgi_end_request(FastCGI *f) {
    if (!f->headers_done) {
        Buffer out = {0};
        size_t body_len = f->response.len;
        buffer_puts(&out, "HTTP/1.1 200 OK\r\n");
        buffer_printf(&out, "Connection: %s\r\n",
                      f->client_keep_alive ? "keep-alive" : "close");
        buffer_printf(&out, "Content-Length: %zu\r\n\r\n", body_len);
        if (body_len) buffer_append(&out, f->response.data, body_len);
        buffer_free(&f->response);
        f->response = out;
        f->done = 1;
        f->status = 0;
        return;
    }
    if (f->streaming) {
        if (f->stream_has_cl && f->body_done != f->content_length) {
            f->stream_mismatch = 1;
            f->status = 502;
            f->pool_ok = 0;
        } else {
            f->status = 0;
        }
        f->done = 1;
        return;
    }
    {
        size_t body_len = f->response.len > f->header_len
                              ? f->response.len - f->header_len : 0;
        uint64_t cl = (f->is_head && f->app_has_cl)
                          ? f->content_length : (uint64_t)body_len;
        Buffer out = {0};
        if (fcgi_build_head(f, 0, 0, cl, &out)) {
            buffer_free(&out);
            fcgi_fail(f, 502);
            return;
        }
        if (body_len &&
            buffer_append(&out, f->response.data + f->header_len, body_len)) {
            buffer_free(&out);
            fcgi_fail(f, 502);
            return;
        }
        buffer_free(&f->response);
        f->response = out;
    }
    f->done = 1;
    f->status = 0;
}

/* Consume a run of STDOUT payload bytes. */
static void fcgi_stdout(FastCGI *f, const char *data, size_t len) {
    if (f->done || !len) return;
    if (!f->headers_done) {
        if (buffer_append(&f->response, data, len)) {
            fcgi_fail(f, 502);
            return;
        }
        {
            ptrdiff_t end = mf_header_end(f->response.data, f->response.len);
            if (end < 0) {
                if (f->response.len > FCGI_MAX_HEADER) fcgi_fail(f, 502);
                return;
            }
            fcgi_parse_headers(f, (size_t)end);
        }
        return;
    }
    if (f->streaming) {
        fcgi_stream_body(f, data, len);
        return;
    }
    if (buffer_append(&f->response, data, len)) {
        fcgi_fail(f, 502);
        return;
    }
    f->body_done = f->response.len - f->header_len;
    if (f->body_done > FCGI_STREAM_THRESHOLD) {
        /* Large response without a usable upfront length: stream the body
         * close-delimited instead of buffering it without bound. */
        fcgi_start_stream(f, 0, 0);
    }
}

/* Consume complete FCGI records from the receive buffer. */
static void parse_records(FastCGI *f) {
    size_t off = 0;
    int end_clean = 0;
    while (!f->done && f->recv.len - off >= 8) {
        const uint8_t *hdr = (const uint8_t *)f->recv.data + off;
        uint32_t content_len, pad_len, req_id;
        size_t total;
        const char *content;
        if (hdr[0] != 1) {
            fcgi_fail(f, 502);
            break;
        }
        req_id = ((uint32_t)hdr[2] << 8) | hdr[3];
        content_len = ((uint32_t)hdr[4] << 8) | hdr[5];
        pad_len = hdr[6];
        total = 8 + content_len + pad_len;
        if (f->recv.len - off < total) break;
        content = f->recv.data + off + 8;
        switch (hdr[1]) {
        case FCGI_STDOUT:
            if (req_id != 1) { fcgi_fail(f, 502); break; }
            fcgi_stdout(f, content, content_len);
            break;
        case FCGI_STDERR:
            if (req_id != 1) { fcgi_fail(f, 502); break; }
            break; /* discarded */
        case FCGI_END_REQUEST: {
            const uint8_t *body = (const uint8_t *)content;
            uint32_t app_status = 0;
            uint8_t protocol_status = 0;
            if (req_id != 1) { fcgi_fail(f, 502); break; }
            if (content_len >= 4)
                app_status = ((uint32_t)body[0] << 24) |
                             ((uint32_t)body[1] << 16) |
                             ((uint32_t)body[2] << 8) | body[3];
            if (content_len >= 5)
                protocol_status = body[4];
            /* php-fpm's own header defines FCGI_REQUEST_COMPLETE = 0 while
             * the official FastCGI spec (libfcgi) uses 1; accept both. */
            if (app_status || (protocol_status != 0 && protocol_status != 1)) {
                fcgi_fail(f, 502);
                break;
            }
            fcgi_end_request(f);
            if (f->done && f->status == 0) end_clean = 1;
            break;
        }
        default:
            break; /* ABORT_REQUEST, PARAMS, STDIN: ignored */
        }
        off += total;
        if (f->done) break;
        if (f->streaming && f->pending.len) break;
    }
    if (off) {
        size_t rem = f->recv.len - off;
        if (rem) memmove(f->recv.data, f->recv.data + off, rem);
        f->recv.len = rem;
        if (f->recv.data) f->recv.data[rem] = 0;
    }
    if (f->done && end_clean && f->status == 0 && !f->stream_mismatch &&
        f->recv.len == 0 && !f->eof)
        f->pool_ok = 1;
}

static int fcgi_want(const Backend *b);
static int fcgi_event(Backend *b, int event);
static const Buffer *fcgi_response(const Backend *b);
static int fcgi_status(const Backend *b);
static int fcgi_fd(const Backend *b);
static void fcgi_free(Backend *b);
static int fcgi_streams(const Backend *b);
static int fcgi_client_blocked(const Backend *b);
static int fcgi_finished(const Backend *b);
static const Buffer *fcgi_resp_trailers(const Backend *b);

static const BackendOps fcgi_ops = {
    fcgi_want, fcgi_event, fcgi_response, fcgi_status, fcgi_fd, fcgi_free,
    fcgi_streams, fcgi_client_blocked, fcgi_finished, fcgi_resp_trailers
};

static int fcgi_try_retry(FastCGI *f) {
    if (f->retried || !f->from_pool || f->streaming) return -1;
    f->retried = 1;
    if (f->fd >= 0) close(f->fd);
    f->fd = connect_backend(&f->address);
    if (f->fd < 0) { f->fd = -1; return -1; }
    f->connected = 0;
    f->eof = 0;
    f->status = 502;
    f->done = 0;
    f->headers_done = 0;
    f->streaming = 0;
    f->stream_has_cl = 0;
    f->stream_mismatch = 0;
    f->header_len = 0;
    f->content_length = 0;
    f->body_done = 0;
    f->app_has_cl = 0;
    f->pool_ok = 0;
    f->pending.len = 0;
    f->response.len = 0;
    if (f->response.data) f->response.data[0] = 0;
    f->recv.len = 0;
    if (f->recv.data) f->recv.data[0] = 0;
    f->send.len = 0;
    if (f->req.data &&
        buffer_append(&f->send, f->req.data, f->req.len))
        return -1;
    f->from_pool = 0;
    return 0;
}

Backend *backend_create_fastcgi(const Route *route,
                                const HttpRequest *request,
                                const char *raw_headers,
                                const char *client_addr,
                                const char *server_addr, uint16_t server_port,
                                const char *decoded_path,
                                const MfClient *client) {
    FastCGI *f = calloc(1, sizeof(FastCGI));
    (void)server_addr;
    if (!f || !request || !client) { free(f); return NULL; }
    f->ops = &fcgi_ops;
    f->fd = -1;
    f->client = client;
    f->status = 502;
    f->client_keep_alive = request->keep_alive;
    f->is_head = slice_ieq(request->method, "HEAD");
    f->address = route->address;
    build_request(f, request, raw_headers, client_addr, server_port,
                  decoded_path, route);
    if (buffer_append(&f->req, f->send.data ? f->send.data : "",
                      f->send.len)) {
        fcgi_destroy(f);
        return NULL;
    }
    f->fd = fcgi_pool_get(&route->address);
    if (f->fd >= 0) {
        f->from_pool = 1;
        f->connected = 1;
    } else {
        f->fd = connect_backend(&route->address);
        if (f->fd < 0) {
            fcgi_destroy(f);
            return NULL;
        }
    }
    return (Backend *)f;
}

static int fcgi_want(const Backend *b) {
    const FastCGI *f = (const FastCGI *)b;
    if (f->done) return 0;
    if (f->send.len) return BEV_WRITE;
    if (f->streaming && f->pending.len) return 0;
    return BEV_READ;
}

static int fcgi_event(Backend *b, int event) {
    FastCGI *f = (FastCGI *)b;
    if (event == BEV_TIMEOUT) {
        if (f->done) return fcgi_result(f);
        if (f->streaming) {
            fcgi_fail(f, 504);
            return 1;
        }
        fcgi_fail(f, 504);
        return -1;
    }
    if (event == BEV_FLUSH) {
        size_t off = 0;
        if (f->pending.len) {
            while (off < f->pending.len && f->client) {
                ssize_t w = f->client->write(f->client->ctx,
                                             f->pending.data + off,
                                             f->pending.len - off);
                if (w > 0) {
                    off += (size_t)w;
                    continue;
                }
                if (w == 0) break;
                fcgi_fail(f, 502);
                break;
            }
            if (off) {
                memmove(f->pending.data, f->pending.data + off,
                        f->pending.len - off);
                f->pending.len -= off;
            }
        }
        if (f->done) return fcgi_result(f);
        if (f->pending.len) return 0;
        if (f->recv.len) {
            parse_records(f);
            if (f->done) return fcgi_result(f);
            if (f->streaming && f->pending.len) return 0;
        }
        return 0;
    }
    if (f->done) return fcgi_result(f);
    if (event == BEV_WRITE) {
        if (!f->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                if (fcgi_try_retry(f) == 0) return BEV_RECONNECT;
                fcgi_fail(f, 502);
                return fcgi_result(f);
            }
            f->connected = 1;
        }
        while (f->send.len) {
            ssize_t n = write(f->fd, f->send.data, f->send.len);
            if (n > 0) {
                memmove(f->send.data, f->send.data + n,
                        f->send.len - (size_t)n);
                f->send.len -= (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0; /* socket full; wait for EPOLLOUT */
            } else {
                if (fcgi_try_retry(f) == 0) return BEV_RECONNECT;
                fcgi_fail(f, 502);
                return fcgi_result(f);
            }
        }
        return 0;
    }
    /* BEV_READ: read incrementally, parse complete records as they arrive.
     * Streaming responses stop reading while the client sink is blocked so
     * backpressure reaches the app and memory stays bounded. */
    if (f->streaming && f->pending.len) return 0;
    for (;;) {
        ssize_t n;
        if (f->streaming && f->pending.len) return 0;
        if (f->recv.len >= FCGI_MAX_RECV) {
            fcgi_fail(f, 502);
            break;
        }
        if (buffer_reserve(&f->recv, 16384)) {
            fcgi_fail(f, 502);
            break;
        }
        n = read(f->fd, f->recv.data + f->recv.len,
                 f->recv.cap - f->recv.len - 1);
        if (n > 0) {
            f->recv.len += (size_t)n;
            f->recv.data[f->recv.len] = 0;
            parse_records(f);
            if (f->done) return fcgi_result(f);
            if (f->streaming && f->pending.len) return 0;
            continue;
        }
        if (n == 0) {
            f->eof = 1;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        if (fcgi_try_retry(f) == 0) return BEV_RECONNECT;
        fcgi_fail(f, 502);
        break;
    }
    if (f->done) return fcgi_result(f);
    if (f->eof) {
        if (fcgi_try_retry(f) == 0) return BEV_RECONNECT;
        fcgi_fail(f, 502);
        return fcgi_result(f);
    }
    return 0;
}

static const Buffer *fcgi_response(const Backend *b) {
    const FastCGI *f = (const FastCGI *)b;
    return f->done && !f->status && !f->streaming ? &f->response : NULL;
}

static int fcgi_status(const Backend *b) {
    const FastCGI *f = (const FastCGI *)b;
    return f->status ? f->status : 502;
}

static int fcgi_fd(const Backend *b) {
    return ((const FastCGI *)b)->fd;
}

static void fcgi_free(Backend *b) {
    if (b) fcgi_destroy((FastCGI *)b);
}

static int fcgi_streams(const Backend *b) {
    return ((const FastCGI *)b)->streaming;
}

static int fcgi_client_blocked(const Backend *b) {
    return ((const FastCGI *)b)->pending.len ? 1 : 0;
}

static int fcgi_finished(const Backend *b) {
    return ((const FastCGI *)b)->done;
}

static const Buffer *fcgi_resp_trailers(const Backend *b) {
    /* FastCGI has no response-trailer record; HTTP-level trailer sections
     * from proxy upstreams are the supported trailer forwarding source. */
    (void)b;
    return NULL;
}
