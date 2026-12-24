#ifndef MF_HTTP2_H
#define MF_HTTP2_H

#include <stdint.h>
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

/* Frame flags. */
#define H2_FLAG_END_STREAM  0x01
#define H2_FLAG_ACK         0x01
#define H2_FLAG_END_HEADERS 0x04
#define H2_FLAG_PADDED      0x08
#define H2_FLAG_PRIORITY    0x20

/* Error codes (RFC 9113 §7). */
#define H2_ERR_NO_ERROR           0x0
#define H2_ERR_PROTOCOL_ERROR     0x1
#define H2_ERR_INTERNAL_ERROR     0x2
#define H2_ERR_FLOW_CONTROL_ERROR 0x3
#define H2_ERR_SETTINGS_TIMEOUT   0x4
#define H2_ERR_STREAM_CLOSED      0x5
#define H2_ERR_FRAME_SIZE_ERROR   0x6
#define H2_ERR_REFUSED_STREAM     0x7
#define H2_ERR_CANCEL             0x8
#define H2_ERR_COMPRESSION_ERROR  0x9
#define H2_ERR_CONNECT_ERROR      0xa
#define H2_ERR_ENHANCE_YOUR_CALM  0xb
#define H2_ERR_INADEQUATE_SECURITY 0xc
#define H2_ERR_HTTP_1_1_REQUIRED  0xd

/* Client connection preface. */
#define H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define H2_PREFACE_LEN 24

/* Default frame size (RFC 9113 §6.5.2). */
#define H2_DEFAULT_MAX_FRAME_SIZE 16384

/* A parsed frame description. Pointers reference the caller's input
 * buffer and stay valid only until it is reused. */
typedef struct {
    uint8_t type;
    uint8_t flags;
    uint32_t stream_id;
    const char *payload;    /* whole payload (after 9-byte header) */
    size_t payload_len;
    int end_stream;         /* END_STREAM flag set */
    int end_headers;        /* END_HEADERS flag set */
    int ack;                /* ACK flag set (SETTINGS/PING) */
    int padded;             /* PADDED flag set */
    size_t pad_len;         /* pad length byte value, 0 if not padded */
    const char *data;       /* DATA payload (padding stripped) */
    size_t data_len;
    const char *hdr_block;  /* HEADERS/CONTINUATION header block fragment */
    size_t hdr_block_len;
    /* First (id,value) pair for SETTINGS, for convenience/validation. */
    uint16_t setting_id;
    uint32_t setting_value;
    /* GOAWAY fields. */
    uint32_t goaway_last_stream;
    uint32_t goaway_error;
} H2Frame;

/* Per-connection h2 state. Defined here so server.c can access fields. */
struct H2Conn {
    unsigned max_streams;       /* concurrent stream cap from site config */
    size_t max_header_list;     /* header-list cap from site config */
    uint32_t connection_window; /* connection-level flow-control window */
    uint32_t last_error;        /* last H2 connection error code */
    uint32_t last_stream_id_by_peer;
    unsigned open_streams;
    int goaway_sent;
    int goaway_received;
    int settings_ack_pending;
    Hpack hpack;                /* per-connection header table for decoding */
};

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
struct H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list);

/* Frees h2 state (no-op when NULL). */
void http2_conn_destroy(struct H2Conn *h2);

/*
 * Parses one h2 frame from the connection input. Returns:
 *   1  frame parsed and consumed (advances *consumed)
 *   0  incomplete frame, keep bytes buffered
 *  -1  connection error (caller must GOAWAY/close)
 *
 * On success the parsed frame is described in *out.
 */
int http2_frame_parse(struct H2Conn *h2, const char *data, size_t len,
                      size_t *consumed, H2Frame *out);

/* Last connection error (H2 error code), for diagnostics. */
unsigned http2_last_error(const struct H2Conn *h2);

#endif /* MF_HTTP2_H */