#ifndef MF_WS_H
#define MF_WS_H

#include "client.h"
#include "common.h"
#include "http.h"
#include "util.h"

/* Raw WebSocket tunnel (RFC 6455 upgrade terminated by the server).
 *
 * We validate the client's handshake, compute Sec-WebSocket-Accept with
 * SHA-1 + base64, open the route's backend, send it a one-line preamble
 * ("MFWS/1 <target> <client>\\n"), answer the client 101, then move bytes
 * in both directions opaquely with backpressure. Frame codecs live in the
 * backend application (zero-dependency Node app), so any language can host
 * a WebSocket app behind this route. */

#define WS_EV_READ 1
#define WS_EV_WRITE 2
#define WS_EV_ERROR 4

typedef struct WsTunnel WsTunnel;

/* Returns NULL and sets *status on handshake/connect failure. client is
 * the server-owned plaintext sink/source (it encrypts TLS connections). */
WsTunnel *ws_create(const Route *route, const HttpRequest *request,
                    const char *raw_headers, const char *client_addr,
                    const MfClient *client, int *status);
/* Extended CONNECT over HTTP/2 (RFC 8441): no HTTP/1 Upgrade or
 * Sec-WebSocket-Key/Accept handshake — :protocol pseudo-header carries
 * protocol selection. Caller sends HTTP/2 :status 200 HEADERS once ws_ready.
 * Uses Slice target for MFWS/1 preamble and MfClient callbacks for client I/O. */
WsTunnel *ws_create_h2(const Route *route, Slice target,
                       const char *client_addr, const MfClient *client,
                       int *status);
int ws_fd(const WsTunnel *ws);
int ws_want_backend(const WsTunnel *ws);  /* WS_EV_READ | WS_EV_WRITE */
int ws_event(WsTunnel *ws, int events);    /* 1 = done, 0 = continue */
int ws_client_read(WsTunnel *ws);          /* -1 = close connection */
int ws_client_writable(WsTunnel *ws);      /* -1 = close connection */
int ws_client_feed(WsTunnel *ws, const char *data, size_t len);
int ws_wants_client_read(const WsTunnel *ws);
int ws_wants_client_write(const WsTunnel *ws);
int ws_ready(const WsTunnel *ws);          /* 101 fully flushed */
int ws_head_started(const WsTunnel *ws);   /* 101 partially written; too late for 502 */
void ws_destroy(WsTunnel *ws);

#endif
