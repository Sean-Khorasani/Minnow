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
#define H3_SETTINGS_WT_ENABLED               0x20b8933bu
#define H3_SETTINGS_WT_INITIAL_MAX_STREAMS_UNI  0x2b64u
#define H3_SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI 0x2b65u
#define H3_SETTINGS_WT_INITIAL_MAX_DATA         0x2b61u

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
#define H3_ERR_DATAGRAM_ERROR                0x0033

/* WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17). */
#define H3_STREAM_WEBTRANSPORT               0x54
#define H3_WT_STREAM_SIGNAL                  0x41
#define H3_WT_DRAIN_SESSION                  0x78ae
#define H3_WT_CLOSE_SESSION                  0x2843
#define H3_WT_MAX_STREAMS_BIDI               0x190B4D3F
#define H3_WT_MAX_STREAMS_UNI                0x190B4D40
#define H3_WT_MAX_DATA                       0x190B4D3D
#define H3_WT_DATA_BLOCKED                   0x190B4D41
#define H3_WT_STREAMS_BLOCKED_BIDI           0x190B4D43
#define H3_WT_STREAMS_BLOCKED_UNI            0x190B4D44
#define H3_ERR_WT_BUFFERED_STREAM_REJECTED   0x3994bd84
#define H3_ERR_WT_SESSION_GONE               0x170d7b68
#define H3_ERR_WT_FLOW_CONTROL_ERROR         0x045d4487
#define H3_ERR_WT_ALPN_ERROR                 0x0817b3dd
#define H3_ERR_WT_REQUIREMENTS_NOT_MET       0x212c0d48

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
    uint64_t enable_webtransport;   /* SETTINGS_WT_ENABLED (draft-17 codepoint) */
    uint64_t wt_initial_max_streams_uni;
    uint64_t wt_initial_max_streams_bidi;
    uint64_t wt_initial_max_data;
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
    const char *protocol;      /* :protocol (extended CONNECT), else NULL */
    size_t protocol_len;
    int is_connect;
    const HHeader *trailers;  /* request trailer fields, or NULL */
    size_t trailer_count;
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
    /* Optional streamed file body: when body_fd >= 0, H3 takes ownership of
     * the descriptor and reads body_fd_len bytes from body_fd_off in bounded
     * chunks instead of using body/body_len. */
    int body_fd;
    uint64_t body_fd_off;
    uint64_t body_fd_len;
} H3Response;

/* serve() return codes: H3_SERVE_OK fills *resp; H3_SERVE_DEFERRED leaves
 * the response pending and the server later calls h3_conn_respond*(); any
 * other nonzero value produces an internally generated 500 response. */
#define H3_SERVE_OK        0
#define H3_SERVE_DEFERRED  1

typedef struct {
    void *arg;
    /* Queue bytes on QUIC stream `stream_id`; must copy them. fin != 0 sets
     * the QUIC FIN on the last byte (or sends an empty FIN). Returns 0 or -1. */
    int (*send_stream)(void *arg, uint64_t stream_id,
                       const uint8_t *data, size_t len, int fin);
    /* Dispatch a fully received, validated request (or a CONNECT request
     * immediately after its headers). Fills *resp and returns H3_SERVE_OK,
     * H3_SERVE_DEFERRED, or another nonzero for an internal 500. */
    int (*serve)(void *arg, const H3Request *req, H3Response *resp);
    /* Non-WebTransport CONNECT stream payloads (e.g. RFC 9220 WebSocket over
     * HTTP/3). Called for each DATA frame payload (and fin=1 on FIN). */
    void (*connect_data)(void *arg, uint64_t stream_id,
                         const uint8_t *data, size_t len, int fin);
    /* Stream cancelled by the peer (QUIC RESET_STREAM or STOP_SENDING).
     * H3 has already released request state and marked the stream finished. */
    void (*stream_reset)(void *arg, uint64_t stream_id, uint64_t error_code);
    /* WebTransport application callbacks (draft-17). */
    void (*wt_stream)(void *arg, uint64_t session_id, uint64_t stream_id,
                      int is_uni, const uint8_t *data, size_t len, int fin);
    void (*wt_datagram)(void *arg, uint64_t session_id,
                        const uint8_t *data, size_t len);
    /* Queue a QUIC DATAGRAM frame carrying an HTTP/3 Datagram (server layer
     * checks peer max_datagram_frame_size and returns 0 or -1). */
    int (*send_datagram)(void *arg, const uint8_t *data, size_t len);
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
/* Pump streamed response bodies. Queues at most max_bytes per connection per
 * call into send_stream. Returns 1 while more body remains, 0 when complete,
 * -1 on error (h3_conn_error() has the code). */
int h3_conn_pump(H3Conn *h3, size_t max_bytes);
int h3_conn_has_pending(const H3Conn *h3);

/* Server-initiated unidirectional stream IDs created by h3_conn_start. */
uint64_t h3_conn_control_stream_id(const H3Conn *h3);
uint64_t h3_conn_qpack_encoder_stream_id(const H3Conn *h3);
uint64_t h3_conn_qpack_decoder_stream_id(const H3Conn *h3);

/* Notify H3 that the peer reset/stopped a request stream (QUIC RESET_STREAM
 * or STOP_SENDING). Releases cached request state, closes any streamed file
 * body, deactivates WebTransport sessions, marks the stream finished and
 * invokes the stream_reset callback. */
void h3_conn_on_stream_reset(H3Conn *h3, uint64_t stream_id,
                             uint64_t error_code);

/* Feed one received QUIC DATAGRAM payload (HTTP/3 Datagram: Quarter Stream ID
 * + payload). Returns 0 or an H3_ERR_* connection error code. */
uint64_t h3_conn_on_datagram(H3Conn *h3, const uint8_t *data, size_t len);
/* Send arbitrary bytes on an open stream (e.g. WebTransport bidi echo). */
int h3_conn_send_raw(H3Conn *h3, uint64_t stream_id,
                     const uint8_t *data, size_t len, int fin);
/* Send an HTTP/3 Datagram on an active WebTransport session (encodes the
 * quarter stream ID and calls send_datagram). Returns 0 or -1. */
int h3_conn_wt_send_datagram(H3Conn *h3, uint64_t session_id,
                             const uint8_t *data, size_t len);

/* ---- asynchronous / incremental responses ---- */
/* Complete response (HEADERS + DATA [+ FIN]) for a stream whose serve()
 * returned H3_SERVE_DEFERRED. fin != 0 closes the response stream.
 * Returns 0 or an H3_ERR_* code. */
uint64_t h3_conn_respond(H3Conn *h3, uint64_t stream_id, int status,
                         const HHeader *headers, size_t header_count,
                         const uint8_t *body, size_t body_len, int fin);
/* Send a GOAWAY frame on the server control stream carrying the last
 * client-initiated bidirectional stream ID the server will process. New
 * request streams above that ID are ignored. Idempotent; returns 0 or an
 * H3_ERR_* code. */
uint64_t h3_conn_send_goaway(H3Conn *h3, uint64_t last_stream_id);
int h3_conn_goaway_sent(const H3Conn *h3);
uint64_t h3_conn_goaway_last_stream(const H3Conn *h3);
uint64_t h3_conn_last_request_stream(const H3Conn *h3);
int h3_conn_peer_goaway(const H3Conn *h3);
size_t h3_conn_active_requests(const H3Conn *h3);

/* Send only response HEADERS for a deferred stream, keeping it open for
 * subsequent h3_conn_send_data/h3_conn_send_trailers calls. */
uint64_t h3_conn_respond_headers(H3Conn *h3, uint64_t stream_id, int status,
                                 const HHeader *headers, size_t header_count);
/* Send DATA frames on an open response/connect stream. fin != 0 ends the
 * stream (an empty write with fin=1 sends only FIN). */
uint64_t h3_conn_send_data(H3Conn *h3, uint64_t stream_id,
                           const uint8_t *data, size_t len, int fin);
/* Send a response trailer section (HEADERS frame without :status). */
uint64_t h3_conn_send_trailers(H3Conn *h3, uint64_t stream_id,
                               const HHeader *headers, size_t header_count,
                               int fin);
/* Open a server-initiated WebTransport stream for an active session.
 * Returns the new stream ID (server bidi 1 mod 4 or uni 3 mod 4), or 0 when
 * the session is inactive or the peer-granted stream limit is exhausted. */
uint64_t h3_conn_wt_open_stream(H3Conn *h3, uint64_t session_id, int is_uni);
/* Send raw WebTransport payload on an open bidirectional/outgoing stream.
 * Counts bytes against the session's peer-granted WT_MAX_DATA limit and
 * returns 0, or -1 when flow control denies the send or the stream is not
 * open for sending. fin != 0 closes the stream. */
int h3_conn_wt_send_stream(H3Conn *h3, uint64_t stream_id,
                           const uint8_t *data, size_t len, int fin);
/* Snapshot the current peer-granted tx limits for a WebTransport session. */
int h3_conn_wt_session_limits(const H3Conn *h3, uint64_t session_id,
                              uint64_t *max_data, uint64_t *max_bidi,
                              uint64_t *max_uni, uint64_t *used_data);
/* Send a Capsule on the WebTransport CONNECT stream as a DATA frame. */
int h3_conn_wt_send_capsule(H3Conn *h3, uint64_t session_id,
                            uint64_t capsule_type,
                            const uint8_t *payload, size_t len,
                            int fin);
int h3_conn_wt_session_active(const H3Conn *h3, uint64_t session_id);

#endif /* MF_HTTP3_H */
