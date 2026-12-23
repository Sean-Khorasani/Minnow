#ifndef MF_HTTP2_H
#define MF_HTTP2_H

/*
 * HTTP/2 (RFC 9113) types shared by server.c.
 *
 * The server treats an HTTP/2 connection as a multiplexed set of streams
 * mapped onto the existing HTTP/1 request/response dispatch (static file,
 * proxy, FastCGI, WebSocket, SSE). A connection becomes h2 either through
 * TLS ALPN negotiation (`tls_alpn h2,...`) or through h2c prior-knowledge
 * (`http2_prior_knowledge 1`): the client connection preface
 * "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" is the trigger.
 *
 * This header only declares the connection-level state shared between
 * server.c and the h2 implementation; the actual frame parsing lives in
 * http2.c. A connection that is not h2 carries no H2 state.
 */

#include "hpack.h"
#include "util.h"

/* Frame types (RFC 9113 §6.2). */
#define H2_FRAME_DATA          0x0
#define H2_FRAME_HEADERS       0x1
#define H2_FRAME_PRIORITY     0x2
#define H2_FRAME_RST_STREAM    0x3
#define H2_FRAME_SETTINGS      0x4
#define H2_FRAME_PUSH_PROMISE  0x5
#define H2_FRAME_PING          0x6
#define H2_FRAME_GOAWAY        0x7
#define H2_FRAME_WINDOW_UPDATE 0x8
#define H2_FRAME_CONTINUATION  0x9

/* Client connection preface. */
#define H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define H2_PREFACE_LEN 24

/* Per-connection h2 state; NULL on HTTP/1.1 connections. */
typedef struct H2Conn H2Conn;

/*
 * Detects the h2 client preface in the first bytes of a cleartext
 * connection (h2c prior-knowledge). Returns:
 *   1  preface fully present (buffer starts with H2_PREFACE)
 *   0  prefix matches so far but more bytes are needed
 *  -1  not an h2 preface (fall through to HTTP/1)
 */
int http2_preface_partial(const char *data, size_t len);

/*
 * Creates h2 connection state. Returns NULL on allocation failure.
 * max_streams / max_header_list come from the site config.
 */
H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list);

/* Frees h2 state (no-op when NULL). */
void http2_conn_destroy(H2Conn *h2);

/*
 * Parses one h2 frame from the connection input. Returns:
 *   1  frame parsed and consumed (advances *consumed)
 *   0  incomplete frame, keep bytes buffered
 *  -1  connection error (caller must GOAWAY/close)
 */
int http2_frame_parse(H2Conn *h2, const char *data, size_t len,
                      size_t *consumed);

/* Last GOAWAY error code, for diagnostics. */
unsigned http2_last_error(const H2Conn *h2);

#endif /* MF_HTTP2_H */
