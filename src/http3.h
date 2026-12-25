#ifndef MF_HTTP3_H
#define MF_HTTP3_H

#include "hpack.h"
#include "qpack.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>

/* HTTP/3 (RFC 9114): framing, SETTINGS, unidirectional/request stream state
 * machine and QPACK integration. Transport-level wiring (QUIC STREAM frames,
 * 1-RTT packets, connection close, request dispatch) is supplied by callbacks
 * from server.c so this module is testable in isolation. */

#define H3_VERSION_STRING "h3"

/* HTTP/3 frame types (RFC 9114 §7.2). */
#define H3_FRAME_DATA              0x00
#define H3_FRAME_HEADERS           0x01
#define H3_FRAME_CANCEL_PUSH       0x03
#define H3_FRAME_SETTINGS          0x04
#define H3_FRAME_PUSH_PROMISE      0x05
#define H3_FRAME_GOAWAY            0x07
#define H3_FRAME_MAX_PUSH_ID       0x0d

/* Unidirectional stream types (RFC 9114 §6.2, RFC 9204 §4.2). */
#define H3_STREAM_CONTROL          0x00
#define H3_STREAM_PUSH             0x01
#define H3_STREAM_QPACK_ENCODER    0x02
#define H3_STREAM_QPACK_DECODER    0x03

/* SETTINGS identifiers (RFC 9114 §7.2.4, RFC 9204 §5, RFC 9220, RFC 9297). */
#define H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY 0x01
#define H3_SETTINGS_MAX_FIELD_SECTION_SIZE   0x06
#define H3_SETTINGS_QPACK_BLOCKED_STREAMS    0x07
#define H3_SETTINGS_ENABLE_CONNECT_PROTOCOL  0x08
#define H3_SETTINGS_H3_DATAGRAM              0x33
#define H3_SETTINGS_ENABLE_WEBTRANSPORT      0x2b603742u

/* HTTP/3 / QPACK error codes (RFC 9114 §8.1, RFC 9204 §6). */
#define H3_ERR_NO_ERROR                      0x0100
#define H3_ERR_GENERAL_PROTOCOL_ERROR        0x0101
#define H3_ERR_INTERNAL_ERROR                0x0102
#define H3_ERR_STREAM_CREATION_ERROR         0x0103
#define H3_ERR_CLOSED_CRITICAL_STREAM        0x0104
#define H3_ERR_FRAME_UNEXPECTED              0x0105
#define H3_ERR_FRAME_ERROR                   0x0106
#define H3_ERR_EXCESSIVE_LOAD                0x0107
#define H3_ERR_ID_ERROR                      0x0108
#define H3_ERR_SETTINGS_ERROR                0x0109
#define H3_ERR_MISSING_SETTINGS              0x010a
#define H3_ERR_REQUEST_REJECTED              0x010b
#define H3_ERR_REQUEST_CANCELLED             0x010c
#define H3_ERR_REQUEST_INCOMPLETE            0x010d
#define H3_ERR_MESSAGE_ERROR                 0x010e
#define H3_ERR_CONNECT_ERROR                 0x010f
#define H3_ERR_VERSION_FALLBACK              0x0110
#define H3_ERR_QPACK_DECOMPRESSION_FAILED    0x0200
#define H3_ERR_QPACK_ENCODER_STREAM_ERROR    0x0201
#define H3_ERR_QPACK_DECODER_STREAM_ERROR    0x0202

/* QUIC variable-length integers (RFC 9000 §16) used throughout HTTP/3. */
size_t h3_varint_len(uint64_t value);
int h3_varint_encode(uint8_t *out, size_t cap, uint64_t value);
/* Returns 0 on success (*consumed set), 1 if truncated/more bytes needed. */
int h3_varint_decode(const uint8_t *buf, size_t len, uint64_t *value,
                     size_t *consumed);

typedef struct {
    uint64_t type;
    const uint8_t *payload;
    size_t payload_len;
} H3Frame;

/* Decode one frame from a stream buffer. Returns 0 complete (*consumed set),
 * 1 if more bytes are needed, -1 if malformed. */
int h3_frame_decode(const uint8_t *buf, size_t len, H3Frame *out,
                    size_t *consumed);
int h3_frame_encode(Buffer *out, uint64_t type,
                    const uint8_t *payload, size_t payload_len);

typedef struct {
    uint64_t qpack_max_table_capacity;
    uint64_t qpack_blocked_streams;
    uint64_t max_field_section_size;
    int has_max_field_section_size;
    uint64_t enable_connect_protocol;
    uint64_t h3_datagram;
    uint64_t enable_webtransport;
} H3Settings;

void h3_settings_defaults(H3Settings *s);
/* Encode a complete SETTINGS frame (type 0x04) with our settings. */
int h3_settings_encode_frame(Buffer *out, const H3Settings *s);
/* Parse a SETTINGS frame payload. Returns 0 on success or an H3_ERR_* code. */
uint64_t h3_settings_parse(const uint8_t *payload, size_t len,
                           H3Settings *out);

typedef struct {
    const HHeader *headers;
    size_t header_count;
    const char *method;
    size_t method_len;
    const char *scheme;
    size_t scheme_len;
    const char *authority;
    size_t authority_len;
    const char *path;
    size_t path_len;
    const uint8_t *body;
    size_t body_len;
    uint64_t stream_id;
} H3Request;

typedef struct {
    int status;
    HHeader *headers;        /* regular response fields; H3 frees with
                              * hpack_headers_free */
    size_t header_count;
    uint8_t *body;           /* H3 frees with free() */
    size_t body_len;
} H3Response;

typedef struct {
    void *arg;
    /* Queue bytes on QUIC stream `stream_id`; must copy them. fin != 0 sets
     * the QUIC FIN on the last byte (or sends an empty FIN). Returns 0 or -1. */
    int (*send_stream)(void *arg, uint64_t stream_id,
                       const uint8_t *data, size_t len, int fin);
    /* Dispatch a fully received, validated request. Fills *resp and returns
     * 0 on success; nonzero produces an internally generated 500 response. */
    int (*serve)(void *arg, const H3Request *req, H3Response *resp);
} H3Callbacks;

typedef struct H3Conn H3Conn;

/* Create a server-side HTTP/3 connection. `local_settings` may be NULL for
 * defaults. The QPACK decoder's maximum dynamic table capacity is taken from
 * local_settings->qpack_max_table_capacity. */
H3Conn *h3_conn_new(const H3Callbacks *cb, const H3Settings *local_settings);
void h3_conn_destroy(H3Conn *h3);

/* Emit server control stream (type 0x00 + SETTINGS), QPACK encoder stream
 * (type 0x02) and QPACK decoder stream (type 0x03). Idempotent. Returns 0 on
 * success or an H3_ERR_* code. */
uint64_t h3_conn_start(H3Conn *h3);

/* Feed data from a QUIC STREAM frame (possibly out of order). Returns 0 on
 * success or an H3_ERR_* connection error code (also stored in conn error). */
uint64_t h3_conn_on_stream(H3Conn *h3, uint64_t stream_id, uint64_t offset,
                           const uint8_t *data, size_t len, int fin);

uint64_t h3_conn_error(const H3Conn *h3);
int h3_conn_peer_settings_received(const H3Conn *h3);
const H3Settings *h3_conn_peer_settings(const H3Conn *h3);
const H3Settings *h3_conn_local_settings(const H3Conn *h3);
/* Server-initiated unidirectional stream IDs created by h3_conn_start. */
uint64_t h3_conn_control_stream_id(const H3Conn *h3);
uint64_t h3_conn_qpack_encoder_stream_id(const H3Conn *h3);
uint64_t h3_conn_qpack_decoder_stream_id(const H3Conn *h3);

#endif /* MF_HTTP3_H */
