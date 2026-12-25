/* FastCGI backend (php-cgi, fcgiwrap, ...).
 *
 * Speaks the FastCGI responder protocol: BEGIN_REQUEST, PARAMS, STDIN
 * (request body), then collects STDOUT records into the client response.
 * STDERR is discarded. One backend connection per request.
 */
#include "backend.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/un.h>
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

typedef struct FastCGI {
    const BackendOps *ops;
    int fd;
    Buffer send;     /* protocol bytes not yet written */
    Buffer recv;     /* raw protocol bytes not yet consumed */
    Buffer response; /* collected STDOUT payload */
    int connected;
    int eof;
    int status;
    int done;
    int client_keep_alive;
} FastCGI;

static void fcgi_destroy(FastCGI *f) {
    if (f->fd >= 0) close(f->fd);
    buffer_free(&f->send);
    buffer_free(&f->recv);
    buffer_free(&f->response);
    free(f);
}

static int connect_backend(const Address *address) {
    int fd, one = 1;
    struct sockaddr_storage addr;
    socklen_t addrlen;
    memset(&addr, 0, sizeof(addr));
#ifndef _WIN32
    if (address->is_unix) {
        struct sockaddr_un un;
        memset(&un, 0, sizeof(un));
        un.sun_family = AF_UNIX;
        memcpy(un.sun_path, address->path, strlen(address->path) + 1);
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
    if (address->ipv6) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&addr;
        a6->sin6_family = AF_INET6;
        memcpy(&a6->sin6_addr, address->v6, 16);
        a6->sin6_port = htons(address->port);
        addrlen = sizeof(*a6);
        fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    } else {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&addr;
        a4->sin_family = AF_INET;
        memcpy(&a4->sin_addr, address->v4, 4);
        a4->sin_port = htons(address->port);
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

    /* BEGIN_REQUEST content: role (2 bytes BE) = FCGI_RES, flags = 0
     * (one connection per request; the server may close after replying). */
    memset(begin, 0, sizeof(begin));
    begin[1] = FCGI_RES;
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

/* Frame the app's stdout as a complete HTTP response for the client:
 * turn the leading "Status: xxx" line into the status line and guarantee
 * a Content-Length so keep-alive clients can find the body end. */
static void frame_response(FastCGI *f) {
    Buffer *r = &f->response;
    Buffer out = {0};
    size_t i, hdr_end = 0, line_start;
    int have_cl = 0, have_conn = 0;

    if (!r->len) return;

    /* End of the app's header lines: index of the first CRLFCRLF. */
    for (i = 0; i + 3 < r->len; i++) {
        if (r->data[i] == '\r' && r->data[i + 1] == '\n' &&
            r->data[i + 2] == '\r' && r->data[i + 3] == '\n') {
            hdr_end = i;
            break;
        }
    }
    if (!hdr_end && (r->len < 4 || memcmp(r->data, "\r\n\r\n", 4))) {
        /* No header block at all: frame the whole payload as the body. */
        buffer_printf(&out, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n"
                            "Connection: %s\r\n\r\n", r->len,
                      f->client_keep_alive ? "keep-alive" : "close");
        buffer_append(&out, r->data, r->len);
        buffer_free(r);
        *r = out;
        return;
    }

    /* Did the app already frame the body with Content-Length? */
    for (line_start = 0; line_start < hdr_end; ) {
        size_t j = line_start, line_end;
        while (j + 1 < hdr_end &&
               !(r->data[j] == '\r' && r->data[j + 1] == '\n'))
            j++;
        line_end = (j + 1 < hdr_end) ? j : hdr_end;
        if (line_end - line_start >= 14 &&
            !strncasecmp(r->data + line_start, "content-length:", 14))
            have_cl = 1;
        if (line_end - line_start >= 11 &&
            !strncasecmp(r->data + line_start, "connection:", 11))
            have_conn = 1;
        line_start = (j + 1 < hdr_end) ? j + 2 : hdr_end;
    }

    if (!strncasecmp(r->data, "status:", 7)) {
        /* "Status: xxx" becomes the status line; keep the rest verbatim. */
        buffer_puts(&out, "HTTP/1.1");
        buffer_append(&out, r->data + 7, hdr_end - 7 + 2);
    } else {
        buffer_puts(&out, "HTTP/1.1 200 OK\r\n");
        buffer_append(&out, r->data, hdr_end + 2);
    }
    if (!have_cl)
        buffer_printf(&out, "Content-Length: %zu\r\n",
                      r->len - hdr_end - 4);
    if (!have_conn)
        buffer_printf(&out, "Connection: %s\r\n",
                      f->client_keep_alive ? "keep-alive" : "close");
    buffer_append(&out, "\r\n", 2);
    buffer_append(&out, r->data + hdr_end + 4, r->len - hdr_end - 4);
    buffer_free(r);
    *r = out;
}

/* Consume complete FCGI records from the receive buffer. */
static void parse_records(FastCGI *f) {
    size_t off = 0;
    while (f->recv.len - off >= 8) {
        const uint8_t *hdr = (const uint8_t *)f->recv.data + off;
        uint32_t content_len = ((uint32_t)hdr[4] << 8) | hdr[5];
        uint32_t pad_len = hdr[6];
        size_t total = 8 + content_len + pad_len;
        if (f->recv.len - off < total) break;
        if (hdr[0] != 1) {
            f->status = 502;
            f->done = 1;
            return;
        }
        switch (hdr[1]) {
        case FCGI_STDOUT:
            if (content_len)
                buffer_append(&f->response, f->recv.data + off + 8, content_len);
            break;
        case FCGI_STDERR:
            break; /* discarded */
        case FCGI_END_REQUEST: {
            /* Content: appStatus (4 bytes BE), protocolStatus (1), padding.
             * A successful request ends with appStatus=0 and
             * protocolStatus=FCGI_REQUEST_COMPLETE (1); anything else is
             * reported as a gateway failure. */
            const uint8_t *body = (const uint8_t *)(f->recv.data + off + 8);
            uint32_t app_status = 0;
            uint8_t protocol_status = 0;
            if (content_len >= 4)
                app_status = ((uint32_t)body[0] << 24) |
                             ((uint32_t)body[1] << 16) |
                             ((uint32_t)body[2] << 8) | body[3];
            if (content_len >= 5)
                protocol_status = body[4];
            /* php-fpm's own header defines FCGI_REQUEST_COMPLETE = 0 while
             * the official FastCGI spec (libfcgi) uses 1; accept both. */
            f->status = (app_status || (protocol_status != 0 && protocol_status != 1))
                            ? 502 : 0;
            f->done = 1;
            if (!f->status) frame_response(f);
            break;
        }
        default:
            break; /* PARAMS, BEGIN_RESPONSE, DATA, ABORT: skipped */
        }
        off += total;
        if (f->done) break;
    }
    if (off) {
        memmove(f->recv.data, f->recv.data + off, f->recv.len - off);
        f->recv.len -= off;
    }
}

static int fcgi_want(const Backend *b);
static int fcgi_event(Backend *b, int event);
static const Buffer *fcgi_response(const Backend *b);
static int fcgi_status(const Backend *b);
static int fcgi_fd(const Backend *b);
static void fcgi_free(Backend *b);
/* FastCGI responses are fully buffered, so the streaming hooks never fire. */
static int fcgi_no(const Backend *b) { (void)b; return 0; }

static const BackendOps fcgi_ops = {
    fcgi_want, fcgi_event, fcgi_response, fcgi_status, fcgi_fd, fcgi_free,
    fcgi_no, fcgi_no, fcgi_no
};

Backend *backend_create_fastcgi(const Route *route,
                                const HttpRequest *request,
                                const char *raw_headers,
                                const char *client_addr,
                                const char *server_addr, uint16_t server_port,
                                const char *decoded_path,
                                const MfClient *client) {
    FastCGI *f = calloc(1, sizeof(FastCGI));
    (void)client;
    (void)server_addr;
    if (!f || !request) { free(f); return NULL; }
    f->ops = &fcgi_ops;
    f->fd = -1;
    f->status = 502;
    f->client_keep_alive = request->keep_alive;
    build_request(f, request, raw_headers, client_addr, server_port,
                  decoded_path, route);
    f->fd = connect_backend(&route->address);
    if (f->fd < 0) {
        fcgi_destroy(f);
        return NULL;
    }
    return (Backend *)f;
}

static int fcgi_want(const Backend *b) {
    const FastCGI *f = (const FastCGI *)b;
    if (f->done) return 0;
    return f->send.len ? BEV_WRITE : BEV_READ;
}

static int fcgi_event(Backend *b, int event) {
    FastCGI *f = (FastCGI *)b;
    if (f->done) return f->status ? -1 : 1;
    if (event == BEV_TIMEOUT) {
        f->status = 504;
        f->done = 1;
        return -1;
    }
    if (event == BEV_WRITE) {
        if (!f->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                f->status = 502;
                f->done = 1;
                return -1;
            }
            f->connected = 1;
        }
        while (f->send.len) {
            ssize_t n = write(f->fd, f->send.data, f->send.len);
            if (n > 0) {
                memmove(f->send.data, f->send.data + n, f->send.len - (size_t)n);
                f->send.len -= (size_t)n;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return 0; /* socket full; wait for EPOLLOUT */
            } else {
                f->status = 502;
                f->done = 1;
                return -1;
            }
        }
        return 0;
    }
    /* BEV_READ: drain the socket, then consume complete records. */
    for (;;) {
        ssize_t n;
        if (buffer_reserve(&f->recv, 16384)) {
            f->status = 502;
            f->done = 1;
            return -1;
        }
        n = read(f->fd, f->recv.data + f->recv.len, f->recv.cap - f->recv.len - 1);
        if (n > 0) {
            f->recv.len += (size_t)n;
            f->recv.data[f->recv.len] = 0;
            continue;
        }
        if (n == 0) {
            f->eof = 1;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        f->status = 502;
        f->done = 1;
        return -1;
    }
    parse_records(f);
    if (f->done) return f->status ? -1 : 1;
    if (f->eof) {
        /* Backend closed without END_REQUEST. */
        f->status = 502;
        f->done = 1;
        return -1;
    }
    return 0;
}

static const Buffer *fcgi_response(const Backend *b) {
    const FastCGI *f = (const FastCGI *)b;
    return f->done && !f->status ? &f->response : NULL;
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