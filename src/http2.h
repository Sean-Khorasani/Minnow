#ifndef MF_HTTP2_H
#define MF_HTTP2_H

#include "hpack.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>

/* Frame types (RFC 9113 §4 / §6). */
#define H2_FRAME_DATA          0x0
#define H2_FRAME_HEADERS       0x1
#define H2_FRAME_PRIORITY      0x2
#define H2_FRAME_RST_STREAM    0x3
#define H2_FRAME_SETTINGS      0x4
#define H2_FRAME_PUSH_PROMISE  0x5
#define H2_FRAME_PING          0x6
#define H2_FRAME_GOAWAY        0x7
#define H2_FRAME_WINDOW_UPDATE 0x8
#define H2_FRAME_CONTINUATION  0x9
#define H2_FRAME_PRIORITY_UPDATE 0x10 /* RFC 9218 §7.1 */

/* Frame flags (RFC 9113 §4.1.1). */
#define H2_FLAG_END_STREAM  0x01
#define H2_FLAG_ACK         0x01
#define H2_FLAG_END_HEADERS 0x04
#define H2_FLAG_PADDED      0x08
#define H2_FLAG_PRIORITY    0x20

/* Error codes (RFC 9113 §7, plus extended codes share numbering). */
#define H2_ERR_NO_ERROR               0x0
#define H2_ERR_PROTOCOL_ERROR         0x1
#define H2_ERR_INTERNAL_ERROR         0x2
#define H2_ERR_FLOW_CONTROL_ERROR     0x3
#define H2_ERR_SETTINGS_TIMEOUT       0x4
#define H2_ERR_STREAM_CLOSED          0x5
#define H2_ERR_FRAME_SIZE_ERROR       0x6
#define H2_ERR_REFUSED_STREAM         0x7
#define H2_ERR_CANCEL                 0x8
#define H2_ERR_COMPRESSION_ERROR      0x9
#define H2_ERR_CONNECT_ERROR          0xa
#define H2_ERR_ENHANCE_YOUR_CALM      0xb
#define H2_ERR_HTTP_1_1_REQUIRED      0xd

/* SETTINGS identifiers (RFC 9113 §6.5.2 + RFC 8441 §3). */
#define H2_SETTINGS_HEADER_TABLE_SIZE       0x1
#define H2_SETTINGS_ENABLE_PUSH             0x2
#define H2_SETTINGS_MAX_CONCURRENT_STREAMS  0x3
#define H2_SETTINGS_INITIAL_WINDOW_SIZE     0x4
#define H2_SETTINGS_MAX_FRAME_SIZE          0x5
#define H2_SETTINGS_MAX_HEADER_LIST_SIZE    0x6
#define H2_SETTINGS_ENABLE_CONNECT_PROTOCOL 0x8

/* Client connection preface (RFC 9113 §3.4). */
#define H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define H2_PREFACE_LEN 24

#define H2_FRAME_HEADER_LEN 9
#define H2_DEFAULT_MAX_FRAME_SIZE 16384u
#define H2_MAX_FRAME_SIZE_LIMIT 16777215u
#define H2_DEFAULT_WINDOW_SIZE 65535u
#define H2_MAX_WINDOW_SIZE 2147483647u

/* A parsed frame description. Pointer fields reference the caller's input
 * buffer and stay valid only until it is overwritten/reallocated.
 * payload_len is the exact RFC 9113 payload length (24-bit header length). */
typedef struct {
    uint8_t type;
    uint8_t flags;
    uint32_t stream_id;
    const uint8_t *payload;
    size_t payload_len;

    int end_stream;
    int end_headers;
    int ack;
    int padded;

    /* DATA / HEADERS padding info (pad_len excludes the pad-length byte). */
    size_t pad_len;

    /* PRIORITY info (also populated for HEADERS with PRIORITY flag). */
    int priority_exclusive;
    uint32_t priority_dep;
    uint8_t priority_weight;

    /* DATA octets (padding stripped) or HEADERS header block fragment. */
    const uint8_t *data;
    size_t data_len;
    const uint8_t *hdr_block;
    size_t hdr_block_len;

    /* WINDOW_UPDATE increment (31-bit, nonzero on success). */
    uint32_t window_increment;

    /* SETTINGS first pair (for diagnostics; payload carries all pairs). */
    uint16_t setting_id;
    uint32_t setting_value;

    /* RST_STREAM error code / GOAWAY fields. */
    uint32_t error_code;
    uint32_t goaway_last_stream;

    /* RFC 9218 PRIORITY_UPDATE (HTTP/2 frame type 0x10). */
    uint32_t priority_element;
    const uint8_t *priority_field;
    size_t priority_field_len;
} H2Frame;

/* Per-connection HTTP/2 state (frame/HPACK/flow-control layer). */
typedef struct H2Conn H2Conn;

struct H2Conn {
    /* Local receive limits from site config. */
    unsigned max_streams;          /* concurrent peer-initiated streams cap */
    size_t max_header_list;        /* header-list byte cap */
    uint32_t local_max_frame_size; /* max inbound frame payload we accept */

    /* Peer SETTINGS values (our sending constraints). */
    uint32_t peer_initial_window_size;
    uint32_t peer_max_frame_size;
    uint32_t peer_max_concurrent_streams;
    uint32_t peer_header_table_size;
    uint32_t peer_max_header_list_size; /* 0 = not specified by peer */
    int peer_enable_connect_protocol;
    int peer_enable_push;        /* client willingness to receive push */

    /* Connection-level flow-control windows. */
    uint32_t connection_window;    /* outbound connection send window */
    uint32_t recv_connection_window; /* inbound connection receive window */

    /* Lifecycle / diagnostics. */
    int preface_received;
    int settings_received;
    unsigned settings_ack_pending;
    int goaway_sent;
    int goaway_received;
    uint32_t goaway_last_stream_id;
    unsigned open_streams;
    uint32_t last_stream_id_by_peer;
    uint32_t last_error;
    uint32_t err_stream_id;        /* nonzero when err_is_stream */
    int err_is_stream;
    int64_t stream_window_delta;   /* sum of INITIAL_WINDOW_SIZE deltas from last SETTINGS */

    /* HPACK contexts (separate decoder and encoder tables). */
    Hpack hpack;                   /* decoder: peer -> us */
    Hpack hpack_enc;               /* encoder: us -> peer */
    int enc_table_size_dirty;      /* emit Dynamic Table Size Update next encode */
};

/* Returns 1 if full 24-byte preface present and matches, 0 if data is a
 * matching proper prefix shorter than 24 bytes, -1 if bytes diverge. */
int http2_preface_partial(const uint8_t *data, size_t len);

struct H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list);
void http2_conn_destroy(struct H2Conn *h2);

/* Parses one HTTP/2 frame from [data, data+len).
 * Returns 1 on complete valid frame (*consumed = 9 + payload length), 0 on
 * incomplete input (*consumed = 0, no error state set), or -1 on protocol
 * error (h2->last_error and err_stream_id/err_is_stream set, *consumed = 0).
 * Unknown frame types are returned with their raw payload for the caller
 * to ignore (RFC 9113 §4.1). */
int http2_frame_parse(struct H2Conn *h2, const uint8_t *data, size_t len,
                      size_t *consumed, H2Frame *out);

unsigned http2_last_error(const struct H2Conn *h2);

/* Frame builders (all append to Buffer *out; return 0 or -1 on OOM/arg). */
int http2_pack_frame(Buffer *out, uint8_t type, uint8_t flags,
                     uint32_t stream_id, const void *payload, size_t len);
int http2_pack_settings(Buffer *out, const uint16_t *ids,
                        const uint32_t *values, size_t count);
int http2_pack_ping(Buffer *out, int ack, const uint8_t payload[8]);
int http2_pack_rst_stream(Buffer *out, uint32_t stream_id, uint32_t error_code);
int http2_pack_goaway(Buffer *out, uint32_t last_stream_id,
                      uint32_t error_code, const char *debug, size_t debug_len);
int http2_pack_window_update(Buffer *out, uint32_t stream_id, uint32_t increment);

/* Encodes fields via HPACK and emits HEADERS (+ CONTINUATION frames as
 * needed for peer_max_frame_size). Returns 0 on success, -1 on error. */
int http2_pack_headers(Hpack *enc, Buffer *out, uint32_t stream_id,
                       int end_stream, const HpackField *fields,
                       size_t field_count, size_t max_frame_size,
                       int use_huffman);

#endif /* MF_HTTP2_H */
