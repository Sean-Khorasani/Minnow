/* Raw WebSocket tunnel: terminate the RFC 6455 upgrade here, tunnel bytes
 * to a raw frame-speaking backend over TCP/unix. See ws.h. */
#include "ws.h"
#include "sha1.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#ifndef _WIN32
#include <sys/un.h>
#include "resolver.h"
#endif

#define WS_MAX_PENDING (1024u * 1024u)
static const char ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

struct WsTunnel {
    const MfClient *client; /* server-owned client sink/source (plain/TLS) */
    int bfd;
    int connected;  /* backend connect() completed */
    int head_started; /* some bytes of the 101 response reached the client */
    int ready;      /* 101 response flushed to the client */
    int finished;
    Buffer preamble; /* MFWS/1 line not yet written to the backend */
    Buffer head;     /* 101 response not yet written to the client */
    Buffer c2b;      /* client -> backend pending bytes */
    Buffer b2c;      /* backend -> client pending bytes */
};

/* ---------- handshake helpers ---------- */

static int b64_value(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* Strict RFC 4648 decode; returns decoded byte count or -1. */
static int b64_decode(const char *in, size_t len, unsigned char *out,
                      size_t out_cap) {
    size_t i = 0, o = 0;
    if (!len || len % 4) return -1;
    while (i < len) {
        int a = b64_value((unsigned char)in[i]);
        int b = b64_value((unsigned char)in[i + 1]);
        int c = in[i + 2] == '=' ? -2 : b64_value((unsigned char)in[i + 2]);
        int d = in[i + 3] == '=' ? -2 : b64_value((unsigned char)in[i + 3]);
        if (a < 0 || b < 0 || c == -1 || d == -1) return -1;
        if (c == -2 && d != -2) return -1;
        if (o >= out_cap) return -1;
        out[o++] = (unsigned char)((a << 2) | (b >> 4));
        if (c >= 0) {
            if (o >= out_cap) return -1;
            out[o++] = (unsigned char)((b << 4) | (c >> 2));
            if (d >= 0) {
                if (o >= out_cap) return -1;
                out[o++] = (unsigned char)((c << 6) | d);
            }
        }
        i += 4;
    }
    return (int)o;
}

static void b64_encode(const unsigned char *in, size_t len, char *out) {
    static const char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i = 0, o = 0;
    while (i + 3 <= len) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i + 1] << 8) |
                     in[i + 2];
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = table[(v >> 6) & 63];
        out[o++] = table[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned v = (unsigned)in[i] << 16;
        if (i + 1 < len) v |= (unsigned)in[i + 1] << 8;
        out[o++] = table[(v >> 18) & 63];
        out[o++] = table[(v >> 12) & 63];
        out[o++] = i + 1 < len ? table[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = 0;
}

static int contains_token(Slice value, const char *token) {
    size_t i = 0;
    while (i < value.n) {
        size_t start, end;
        while (i < value.n && (value.p[i] == ' ' || value.p[i] == '\t' ||
                               value.p[i] == ','))
            i++;
        start = i;
        while (i < value.n && value.p[i] != ',') i++;
        end = i;
        while (end > start && (value.p[end - 1] == ' ' || value.p[end - 1] == '\t'))
            end--;
        if (slice_ieq((Slice){value.p + start, end - start}, token)) return 1;
    }
    return 0;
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
    if (connect(fd, (struct sockaddr *)&addr, addrlen) &&
        errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ---------- lifecycle ---------- */

WsTunnel *ws_create(const Route *route, const HttpRequest *request,
                    const char *raw_headers, const char *client_addr,
                    const MfClient *client, int *status) {
    WsTunnel *ws;
    HttpHeaderIter iter;
    Slice name, value, key = {0}, version = {0}, upgrade = {0},
                    connection = {0};
    unsigned char key_bytes[32], digest[20];
    char accept[40];
    char combined[256];
    int key_len, n;

    if (!request->minor || (!slice_ieq(request->method, "GET") && !slice_ieq(request->method, "CONNECT"))) {
        *status = 400;
        return NULL;
    }
    http_header_iter_init(request, raw_headers, &iter);
    while (http_header_next(&iter, &name, &value)) {
        if (slice_ieq(name, "sec-websocket-key")) key = value;
        else if (slice_ieq(name, "sec-websocket-version")) version = value;
        else if (slice_ieq(name, "upgrade")) upgrade = value;
        else if (slice_ieq(name, "connection")) connection = value;
    }
    if (!contains_token(upgrade, "websocket") ||
        !contains_token(connection, "upgrade")) {
        *status = 426;
        return NULL;
    }
    if (!version.n || !slice_ieq(version, "13")) {
        *status = 426;
        return NULL;
    }
    if (!key.n || key.n + 1 > sizeof(combined) - sizeof(ws_guid)) {
        *status = 400;
        return NULL;
    }
    key_len = b64_decode(key.p, key.n, key_bytes, sizeof(key_bytes));
    if (key_len != 16) {
        *status = 400;
        return NULL;
    }

    /* accept = base64(sha1(key || GUID)) */
    n = snprintf(combined, sizeof(combined), "%.*s%s", (int)key.n, key.p,
                 ws_guid);
    if (n < 0 || (size_t)n >= sizeof(combined)) {
        *status = 400;
        return NULL;
    }
    {
        Sha1 sha;
        sha1_init(&sha);
        sha1_update(&sha, combined, (size_t)n);
        sha1_final(&sha, digest);
    }
    b64_encode(digest, sizeof(digest), accept);

    ws = calloc(1, sizeof(*ws));
    if (!ws || !client) {
        free(ws);
        *status = 500;
        return NULL;
    }
    ws->client = client;
    ws->bfd = connect_backend(&route->address);
    if (ws->bfd < 0) {
        free(ws);
        *status = 502;
        return NULL;
    }
    ws->connected = 0; /* first EPOLLOUT confirms connect() via SO_ERROR */
    buffer_printf(&ws->head,
                  "HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\n"
                  "Connection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: %s\r\n\r\n",
                  accept);
    buffer_printf(&ws->preamble, "MFWS/1 %.*s %s\n",
                  (int)request->target.n, request->target.p,
                  client_addr ? client_addr : "-");
    if (!ws->head.data || !ws->preamble.data) {
        ws_destroy(ws);
        *status = 500;
        return NULL;
    }
    return ws;
}

/* RFC 8441 Extended CONNECT WebSocket tunnel (over HTTP/2 DATA byte stream).
 * Identical backend MFWS/1 preamble and raw WebSocket frame pipe as HTTP/1 ws
 * routes, but ws->head stays empty: the HTTP/2 server emits :status 200 HEADERS
 * once ws_ready() and treats END_STREAM / RST_STREAM(CANCEL) as tunnel close. */
WsTunnel *ws_create_h2(const Route *route, Slice target,
                       const char *client_addr, const MfClient *client,
                       int *status) {
    WsTunnel *ws;
    if (!route || !target.p || !target.n || !client) {
        *status = 400;
        return NULL;
    }
    ws = calloc(1, sizeof(*ws));
    if (!ws) {
        *status = 500;
        return NULL;
    }
    ws->client = client;
    ws->bfd = connect_backend(&route->address);
    if (ws->bfd < 0) {
        free(ws);
        *status = 502;
        return NULL;
    }
    ws->connected = 0;
    buffer_printf(&ws->preamble, "MFWS/1 %.*s %s\n",
                  (int)target.n, target.p, client_addr ? client_addr : "-");
    if (!ws->preamble.data) {
        ws_destroy(ws);
        *status = 500;
        return NULL;
    }
    return ws;
}

void ws_destroy(WsTunnel *ws) {
    if (!ws) return;
    if (ws->bfd >= 0) close(ws->bfd);
    buffer_free(&ws->preamble);
    buffer_free(&ws->head);
    buffer_free(&ws->c2b);
    buffer_free(&ws->b2c);
    free(ws);
}

int ws_fd(const WsTunnel *ws) { return ws->bfd; }
int ws_ready(const WsTunnel *ws) { return ws->ready; }
int ws_head_started(const WsTunnel *ws) { return ws->head_started; }
int ws_wants_client_read(const WsTunnel *ws) {
    return ws->ready && !ws->finished && ws->c2b.len < WS_MAX_PENDING;
}
int ws_wants_client_write(const WsTunnel *ws) {
    /* Never expose the 101 head until the backend connection is confirmed:
     * if connect() fails the server must still be able to answer 502. */
    return !ws->finished && (ws->b2c.len || (ws->connected && ws->head.len));
}
int ws_want_backend(const WsTunnel *ws) {
    int want = 0;
    if (ws->finished) return 0;
    if (!ws->connected || ws->preamble.len) want |= WS_EV_WRITE;
    if (ws->ready && ws->b2c.len < WS_MAX_PENDING) want |= WS_EV_READ;
    if (ws->ready && ws->c2b.len) want |= WS_EV_WRITE;
    return want;
}

/* ---------- pumps ---------- */

static int write_to_client(WsTunnel *ws, const char *data, size_t len) {
    while (len) {
        ssize_t n = ws->client->write(ws->client->ctx, data, len);
        if (n > 0) {
            data += (size_t)n;
            len -= (size_t)n;
            continue;
        }
        if (n == 0) {
            return buffer_append(&ws->b2c, data, len);
        }
        return -1;
    }
    return 0;
}

static int flush_preamble(WsTunnel *ws) {
    while (ws->preamble.len) {
        ssize_t n = write(ws->bfd, ws->preamble.data, ws->preamble.len);
        if (n > 0) {
            memmove(ws->preamble.data, ws->preamble.data + n,
                    ws->preamble.len - (size_t)n);
            ws->preamble.len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -1;
    }
    return 0;
}

static int flush_head(WsTunnel *ws) {
    while (ws->head.len) {
        ssize_t n = ws->client->write(ws->client->ctx, ws->head.data,
                                      ws->head.len);
        if (n > 0) {
            ws->head_started = 1;
            memmove(ws->head.data, ws->head.data + n,
                    ws->head.len - (size_t)n);
            ws->head.len -= (size_t)n;
            continue;
        }
        if (n == 0) return 0;
        return -1;
    }
    ws->ready = 1;
    return 0;
}

static int flush_c2b(WsTunnel *ws) {
    while (ws->ready && ws->c2b.len) {
        ssize_t n = write(ws->bfd, ws->c2b.data, ws->c2b.len);
        if (n > 0) {
            memmove(ws->c2b.data, ws->c2b.data + n,
                    ws->c2b.len - (size_t)n);
            ws->c2b.len -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
        return -1;
    }
    return 0;
}

static int flush_b2c(WsTunnel *ws) {
    while (ws->b2c.len) {
        ssize_t n = ws->client->write(ws->client->ctx, ws->b2c.data,
                                      ws->b2c.len);
        if (n > 0) {
            memmove(ws->b2c.data, ws->b2c.data + n,
                    ws->b2c.len - (size_t)n);
            ws->b2c.len -= (size_t)n;
            continue;
        }
        if (n == 0) return 0;
        return -1;
    }
    return 0;
}

static int read_backend(WsTunnel *ws) {
    char tmp[16384];
    while (!ws->finished) {
        ssize_t n = read(ws->bfd, tmp, sizeof(tmp));
        if (n > 0) {
            if (ws->b2c.len) buffer_append(&ws->b2c, tmp, (size_t)n);
            else if (write_to_client(ws, tmp, (size_t)n)) ws->finished = 1;
            continue;
        }
        if (n == 0) {
            ws->finished = 1;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
        ws->finished = 1;
        break;
    }
    return 0;
}

int ws_event(WsTunnel *ws, int events) {
    if (ws->finished) return 1;
    if (events & WS_EV_ERROR) {
        ws->finished = 1;
        return 1;
    }
    if (events & WS_EV_WRITE) {
        if (!ws->connected) {
            int error = 0;
            socklen_t len = sizeof(error);
            getsockopt(ws->bfd, SOL_SOCKET, SO_ERROR, &error, &len);
            if (error) {
                ws->finished = 1;
                return 1;
            }
            ws->connected = 1;
        }
        if (flush_preamble(ws)) ws->finished = 1;
        if (!ws->finished && !ws->ready && flush_head(ws)) ws->finished = 1;
        if (!ws->finished && ws->ready && flush_c2b(ws)) ws->finished = 1;
    }
    if (!ws->finished && ws->ready && (events & WS_EV_READ))
        read_backend(ws);
    return ws->finished ? 1 : 0;
}

int ws_client_read(WsTunnel *ws) {
    char tmp[16384];
    if (ws->finished) return -1;
    for (;;) {
        ssize_t n = ws->client->read(ws->client->ctx, tmp, sizeof(tmp));
        if (n > 0) {
            if (buffer_append(&ws->c2b, tmp, (size_t)n)) {
                ws->finished = 1;
                return -1;
            }
            if (ws->c2b.len >= WS_MAX_PENDING) break;
            continue;
        }
        if (n == -2) break; /* would block */
        ws->finished = 1;   /* EOF (0) or fatal error */
        return -1;
    }
    if (flush_c2b(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}

int ws_client_writable(WsTunnel *ws) {
    if (ws->finished) return -1;
    if (ws->head.len) {
        if (!ws->connected) return 0; /* wait for backend connect result */
        if (flush_head(ws)) {
            ws->finished = 1;
            return -1;
        }
    }
    if (flush_b2c(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}

int ws_client_feed(WsTunnel *ws, const char *data, size_t len) {
    if (!len || ws->finished) return 0;
    if (buffer_append(&ws->c2b, data, len)) {
        ws->finished = 1;
        return -1;
    }
    if (ws->ready && flush_c2b(ws)) {
        ws->finished = 1;
        return -1;
    }
    return 0;
}
