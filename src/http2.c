#include "http2.h"
#include <stdlib.h>
#include <string.h>

/* Frame header: 9 bytes (RFC 9113 §6.2).
 * byte0-2: Length (24 bits, big-endian).  Max 16383.
 * byte3:    Type    (8 bits).
 * byte4:    Flags     (8 bits).
 * byte5-8:  StreamID  (31 bits, bit31 reserved for future use).
 *
 * Frame payload: exactly frame_len-9 bytes.
 * Some frame types interpret or strip padding etc.
 *
 * Default max frame size per RFC 9113 §6.5.2: 16384.
 */
#define MAX_FRAME_SIZE 16384

/* ----- h2 connection state (opaque) ----- */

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

/* ----- helpers ----- */

/* Read 24-bit length from data[0..2] */
static uint32_t frame_len_from_header(const char *h) {
    return ((uint32_t)(unsigned char)h[0] << 16) |
           ((uint32_t)(unsigned char)h[1] << 8) |
           ((uint32_t)(unsigned char)h[2]);
}

/* Read frame header; set *out_len, *out_type, *out_flags, *out_stream_id.
 * Returns -1 on error (incomplete, bad length). */
static int parse_frame_header(const char *data, size_t len,
                              uint32_t *out_len, uint8_t *out_type,
                              uint8_t *out_flags, uint32_t *out_stream_id)
{
    if (len < 9) return -1;
    *out_len  = frame_len_from_header(data);
    if (*out_len > MAX_FRAME_SIZE || *out_len == 0) return -1;
    *out_type = (uint8_t)data[3];
    *out_flags = (uint8_t)data[4];
    *out_stream_id = ((uint32_t)(unsigned char)data[5] << 24) |
                     ((uint32_t)(unsigned char)data[6] << 16) |
                     ((uint32_t)(unsigned char)data[7] << 8) |
                     ((uint32_t)(unsigned char)data[8]);
    return 0;
}

/* ----- payload / type helpers ----- */

static int head_bool(uint8_t flags, uint8_t bit) { return (flags & bit) != 0; }

/* --- DATA frame (0x0) ---
 * Flags: END_STREAM(0x1), PADDED(0x8).
 * If PADDED: 1 byte pad_len followed by pad_len bytes of padding.
 * Payload after padding is the data to deliver. */
static int parse_data(const char *payload, size_t plen,
                      uint8_t flags, H2Frame *out)
{
    if (head_bool(flags, 0x08)) { /* PADDED */
        if (plen < 1) return -1;
        out->pad_len = (size_t)(unsigned char)payload[0];
        if (out->pad_len + 1 > plen) return -1;
        out->data = payload + 1;
        out->data_len = plen - 1 - out->pad_len;
        out->padded = 1;
    } else {
        out->data = payload;
        out->data_len = plen;
        out->padded = 0;
    }
    out->end_stream = head_bool(flags, 0x01);
    out->end_headers = 0;
    return 0;
}

/* --- HEADERS frame (0x1) ---
 * Flags: END_STREAM(0x1), END_HEADERS(0x4), PADDED(0x8), PRIORITY(0x20).
 * If PADDED: 1 byte pad_len then pad_len bytes of padding.
 * Header block fragment occupies the space between (priority if set) and padding.
 * For simplicity we expose the raw header block slice. */
static int parse_headers(const char *payload, size_t plen,
                         uint8_t flags, const Hpack *hpack, H2Frame *out)
{
    out->end_stream = head_bool(flags, 0x01);
    out->end_headers = head_bool(flags, 0x04);
    out->padded = head_bool(flags, 0x08);
    if (out->padded) {
        if (plen < 1) return -1;
        out->pad_len = (size_t)(unsigned char)payload[0];
        if (out->pad_len + 1 > plen) return -1;
        out->hdr_block = payload + 1;
        out->hdr_block_len = plen - 1 - out->pad_len;
    } else {
        out->hdr_block = payload;
        out->hdr_block_len = plen;
        out->pad_len = 0;
    }

    /* Optional: validate header block via HPACK if hpack is provided.
     * For now, just copy bytes into output; full decode is a later step. */
    out->payload = (const char *)payload;
    out->payload_len = plen;
    return 0;
}

/* --- PRIORITY frame (0x2) ---
 * Payload: 1 byte (exclusive(1)+weight(7)) + 4 bytes padding (fixed).
 * Actually PRIORITY payload is exactly 5 bytes:
 *   byte 0: weight (low 7 bits) and exclusive flag (high 1 bit)
 *   bytes 1-4: stream identifier of the dependent stream (big-endian) --
 *              Actually RFC: "The exclusive flag and the weight are encoded
 *               as a 1-byte integer. The weight is an integer from 1 to 256."
 *              Then "the Stream Dependency identifier (4 bytes big-endian)."
 * But the "dependency" and weight combine. For simplicity we extract weight
 * and ignore stream dependency. */
static int parse_priority(const char *payload, size_t plen,
                          uint8_t flags, H2Frame *out)
{
    if (plen != 5) return -1; /* exactly 5 bytes */
    uint8_t exclusive = (uint8_t)payload[0] >> 7;
    uint8_t weight = (uint8_t)payload[0] & 0x7F;
    out->setting_id = (uint16_t)weight;
    out->setting_value = (uint32_t)(unsigned char)payload[1]<<24 |
                        (unsigned char)payload[2]<<16 |
                        (unsigned char)payload[3]<<8  |
                        (unsigned char)payload[4];
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    out->padded = 0;
    return 0;
}

/* --- RST_STREAM frame (0x3) ---
 * Payload: 4 bytes (32-bit unsigned error code). Stream ID must not be 0. */
static int parse_rst_stream(const char *payload, size_t plen,
                            uint8_t flags, H2Frame *out)
{
    if (plen != 4) return -1;
    out->goaway_error = (uint32_t)(unsigned char)payload[0]<<24 |
                        (unsigned char)payload[1]<<16 |
                        (unsigned char)payload[2]<<8  |
                        (unsigned char)payload[3];
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    return 0;
}

/* --- SETTINGS frame (0x4) ---
 * Payload: zero or more SETTINGS pairs. Each pair:
 *   ID (16-bit unsigned, most significant byte first) and
 *   Value (32-bit unsigned, most significant byte first).
 * The ACK flag (bit 0) indicates that the frame is an acknowledgment.
 * If ACK is set, payload must be empty. */
static int parse_settings(const char *payload, size_t plen,
                          uint8_t flags, H2Conn *h2, H2Frame *out)
{
    out->ack = head_bool(flags, H2_FLAG_ACK);
    if (out->ack) {
        if (plen != 0) return -1; /* ACK must have empty payload */
        out->payload = payload;
        out->payload_len = 0;
        out->setting_id = 0;
        out->setting_value = 0;
        return 0;
    }
    /* Validate that we have at least one SETTINGS pair (header table size) */
    if (plen == 0) return -1;
    /* Parse first pair: id = bytes 0-1, value = bytes 2-5 */
    if (plen < 6) return -1;
    out->setting_id = ((uint16_t)(unsigned char)payload[0] << 8) |
                      (uint16_t)(unsigned char)payload[1];
    out->setting_value = ((uint32_t)(unsigned char)payload[2] << 24) |
                         ((uint32_t)(unsigned char)payload[3] << 16) |
                         ((uint32_t)(unsigned char)payload[4] << 8)  |
                         (uint32_t)(unsigned char)payload[5];
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    return 0;
}

/* --- PUSH_PROMISE (0x5) --- never sent server-side; ignore. */
static int parse_push_promise(const char *payload, size_t plen,
                              uint8_t flags, H2Conn *h2, H2Frame *out)
{
    (void)payload; (void)plen; (void)flags; (void)h2;
    /* stub */
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    out->ack = 0;
    return 0;
}

/* --- PING frame (0x6) ---
 * Payload: 8 bytes of opaque data.
 * Flags: ACK(0x1). If ACK is set, payload must be exactly 8 bytes.
 * If ACK is not set, payload may be 8 bytes and the receiver should
 * respond with an ACK immediately. */
static int parse_ping(const char *payload, size_t plen,
                      uint8_t flags, H2Conn *h2, H2Frame *out)
{
    out->ack = head_bool(flags, H2_FLAG_ACK);
    if (!out->ack && plen != 8) {
        /* Non-ACK ping should have 8 bytes; reject if not. */
        return -1;
    }
    if (out->ack && plen != 8) {
        /* ACK ping with non-8 payload is error. */
        return -1;
    }
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    return 0;
}

/* --- GOAWAY frame (0x7) ---
 * Payload: last_stream_id (31 bits) + error_code (32 bits) +
 *          optional debug data (variable length).
 * Stream ID in GOAWAY frame must be 0. */
static int parse_goaway(const char *payload, size_t plen,
                        uint8_t flags, H2Conn *h2, H2Frame *out)
{
    if (plen < 8) return -1; /* last_stream_id(4) + error_code(4) */
    out->goaway_last_stream = ((uint32_t)(unsigned char)payload[0] << 24) |
                              ((uint32_t)(unsigned char)payload[1] << 16) |
                              ((uint32_t)(unsigned char)payload[2] << 8)  |
                              ((uint32_t)(unsigned char)payload[3]);
    out->goaway_error = ((uint32_t)(unsigned char)payload[4] << 24) |
                        ((uint32_t)(unsigned char)payload[5] << 16) |
                        ((uint32_t)(unsigned char)payload[6] << 8)  |
                        ((uint32_t)(unsigned char)payload[7]);
    out->goaway_last_stream &= 0x7FFFFFFF; /* clear reserved bit 31 */
    out->payload = payload + 8;
    out->payload_len = plen - 8;
    out->end_stream = 0;
    out->end_headers = 0;
    return 0;
}

/* --- WINDOW_UPDATE frame (0x8) ---
 * Payload: 4 bytes (32-bit window size increment).
 * The first bit of the first byte is reserved and ignored.
 * The remaining 31 bits encode the window size increment (must be > 0). */
static int parse_window_update(const char *payload, size_t plen,
                               uint8_t flags, H2Conn *h2, H2Frame *out)
{
    if (plen != 4) return -1;
    uint32_t incr = ((uint32_t)(unsigned char)payload[0] & 0x7F) << 24 |
                    ((uint32_t)(unsigned char)payload[1] << 16) |
                    ((uint32_t)(unsigned char)payload[2] << 8)  |
                    (uint32_t)(unsigned char)payload[3];
    if (incr == 0) return -1; /* zero increment is error */
    out->payload = payload;
    out->payload_len = plen;
    out->end_stream = 0;
    out->end_headers = 0;
    return 0;
}

/* --- CONTINUATION frame (0x9) ---
 * Flags: END_HEADERS(0x4).
 * Must be preceded by a HEADERS or CONTINUATION frame on the same stream.
 * The stream's END_HEADERS flag must not have been set on the preceding
 * frame. If it has, PROTOCOL_ERROR. */
static int parse_continuation(const char *payload, size_t plen,
                              uint8_t flags, const Hpack *hpack, H2Conn *h2, H2Frame *out)
{
    out->end_headers = head_bool(flags, H2_FLAG_END_HEADERS);
    out->hdr_block = payload;
    out->hdr_block_len = plen;
    out->end_stream = 0;
    out->padded = 0;
    out->pad_len = 0;
    out->payload = payload;
    out->payload_len = plen;
    return 0;
}

/* ----- main frame parser entry point ----- */

int http2_frame_parse(H2Conn *h2, const char *data, size_t len,
                      size_t *consumed, H2Frame *out)
{
    *consumed = 0;

    /* Need at least 9-byte header */
    if (len < 9) return -1;  /* incomplete */

    uint32_t frame_len;
    uint8_t frame_type, frame_flags;
    uint32_t stream_id;
    if (parse_frame_header(data, len, &frame_len, &frame_type, &frame_flags, &stream_id) != 0)
        return -1;

    size_t payload_len = frame_len - 9;  /* after 9-byte header */
    if (payload_len > len - 9) return -1;  /* more payload than input */

    const char *payload = data + 9;

    /* Initialize output */
    out->type = frame_type;
    out->flags = frame_flags;
    out->stream_id = stream_id;
    out->payload = payload;
    out->payload_len = payload_len;
    out->end_stream = 0;
    out->end_headers = 0;
    out->ack = 0;
    out->padded = 0;
    out->pad_len = 0;
    out->data = NULL;
    out->data_len = 0;
    out->hdr_block = NULL;
    out->hdr_block_len = 0;
    out->setting_id = 0;
    out->setting_value = 0;
    out->goaway_last_stream = 0;
    out->goaway_error = 0;

    /* Validate stream_id per frame type */
    /* RST_STREAM/PING/SETTINGS/GOAWAY must have stream_id == 0 */
    if ((frame_type == H2_FRAME_RST_STREAM || frame_type == H2_FRAME_PING ||
         frame_type == H2_FRAME_SETTINGS || frame_type == H2_FRAME_GOAWAY) &&
        stream_id != 0) {
        return -1;  /* PROTOCOL_ERROR */
    }
    /* DATA/HEADERS/PRIORITY/RST_STREAM/CONTINUATION must have stream_id != 0 */
    if ((frame_type == H2_FRAME_DATA || frame_type == H2_FRAME_HEADERS ||
         frame_type == H2_FRAME_PRIORITY || frame_type == H2_FRAME_RST_STREAM ||
         frame_type == H2_FRAME_CONTINUATION) && stream_id == 0) {
        return -1;
    }

    /* Process by frame type */
    switch (frame_type) {
    case H2_FRAME_DATA: {
        if (parse_data(payload, payload_len, frame_flags, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_HEADERS: {
        /* For HEADERS, we pass hpack table for index lookup if needed.
         * Currently we just expose the header block slice. */
        if (parse_headers(payload, payload_len, frame_flags, &h2->hpack, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_PRIORITY: {
        if (parse_priority(payload, payload_len, frame_flags, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_RST_STREAM: {
        if (parse_rst_stream(payload, payload_len, frame_flags, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_SETTINGS: {
        if (parse_settings(payload, payload_len, frame_flags, h2, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_PUSH_PROMISE: {
        /* Not sent server-side, just record payload */
        out->payload = payload;
        out->payload_len = payload_len;
        break;
    }
    case H2_FRAME_PING: {
        if (parse_ping(payload, payload_len, frame_flags, h2, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_GOAWAY: {
        if (parse_goaway(payload, payload_len, frame_flags, h2, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_WINDOW_UPDATE: {
        if (parse_window_update(payload, payload_len, frame_flags, h2, out) != 0)
            return -1;
        break;
    }
    case H2_FRAME_CONTINUATION: {
        if (parse_continuation(payload, payload_len, frame_flags, &h2->hpack, h2, out) != 0)
            return -1;
        break;
    }
    default:
        return -1;  /* unknown frame type -> protocol error */
    }

    *consumed = 9 + payload_len;
    return 0;
}

/* ----- preface detection ----- */

int http2_preface_partial(const char *data, size_t len) {
    if (len < H2_PREFACE_LEN) return 0;
    if (memcmp(data, H2_PREFACE, H2_PREFACE_LEN) != 0)
        return -1;
    return 1;
}

/* ----- h2 connection creation/destruction ----- */

H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list) {
    H2Conn *h2 = (H2Conn *)calloc(1, sizeof(*h2));
    if (!h2) return NULL;
    h2->max_streams = max_streams;
    h2->max_header_list = max_header_list;
    h2->connection_window = 65535; /* default connection flow-control window */
    return h2;
}

void http2_conn_destroy(H2Conn *h2) {
    if (h2) free(h2);
}

/* ----- last error ----- */

unsigned http2_last_error(const H2Conn *h2) {
    return h2 ? h2->last_error : 0;
}