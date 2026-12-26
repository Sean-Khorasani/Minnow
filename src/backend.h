#ifndef MF_BACKEND_H
#define MF_BACKEND_H

#include "client.h"
#include "common.h"
#include "http.h"
#include "util.h"

/* Events passed to backend_event(). */
#define BEV_READ 1
#define BEV_WRITE 2
#define BEV_TIMEOUT 3
#define BEV_FLUSH 4 /* client socket became writable; drain pending bytes */
#define BEV_RECONNECT 5 /* backend replaced its socket fd; reset epoll interest */

/* Every backend struct starts with this vtable pointer; the generic
 * accessors below dispatch through it. backend_dispatch.c implements the
 * per-type constructors and the generic backend_create(). */
typedef struct Backend Backend;

typedef struct BackendOps {
    int (*want)(const Backend *);
    int (*event)(Backend *, int);
    const Buffer *(*response)(const Backend *);
    int (*status)(const Backend *);
    int (*fd)(const Backend *);
    void (*destroy)(Backend *);
    /* Streaming backends (e.g. an SSE proxy hop) write the response body
     * to the client through the MfClient sink as it arrives. The server then
     * manages client-write backpressure through these three hooks. */
    int (*streams)(const Backend *);      /* 1 = body goes direct to client */
    int (*client_blocked)(const Backend *); /* 1 = bytes pending for client */
    int (*finished)(const Backend *);    /* 1 = response fully delivered */
    /* Raw HTTP/1-style response trailer lines ("name: value\r\n"...) from
     * the upstream, or NULL/empty when the protocol/response has none. */
    const Buffer *(*resp_trailers)(const Backend *);
} BackendOps;

struct Backend { const BackendOps *ops; };

static inline int backend_want(const Backend *b) { return b->ops->want(b); }
static inline int backend_event(Backend *b, int event) { return b->ops->event(b, event); }
static inline const Buffer *backend_response(const Backend *b) { return b->ops->response(b); }
static inline int backend_status(const Backend *b) { return b->ops->status(b); }
static inline int backend_fd(const Backend *b) { return b->ops->fd(b); }
static inline void backend_destroy(Backend *b) { b->ops->destroy(b); }
static inline int backend_streams(const Backend *b) { return b->ops->streams(b); }
static inline int backend_client_blocked(const Backend *b) { return b->ops->client_blocked(b); }
static inline int backend_finished(const Backend *b) { return b->ops->finished(b); }
static inline const Buffer *backend_resp_trailers(const Backend *b) {
    return (b && b->ops->resp_trailers) ? b->ops->resp_trailers(b) : NULL;
}

/* Creates a nonblocking connection to the route's backend and starts the
 * request pump. The server drives the backend with backend_event() and uses
 * backend_want() to decide which epoll events to watch. raw_headers points
 * at the client's complete header block (through the blank line);
 * decoded_path is the percent-decoded, traversal-checked request path.
 * client is the server-owned client sink/source: streaming backends write
 * response bodies through it as bytes arrive (the server keeps it
 * writable-managed and encrypts TLS connections). */
Backend *backend_create(RouteType type, const Route *route,
                        const HttpRequest *request, const char *raw_headers,
                        const char *client_addr, const char *server_addr,
                        uint16_t server_port,
                        const char *decoded_path,
                        const MfClient *client);

#endif
