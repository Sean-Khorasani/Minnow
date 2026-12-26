/* HTTP/2 frame codec and connection-level frame state.
 *
 * Implements RFC 9113 (HTTP/2, June 2022), plus SETTINGS_ENABLE_CONNECT_PROTOCOL
 * from RFC 8441 (§3, Extended CONNECT). Frame wire format is RFC 9113 §4:
 * 9-octet header (24-bit payload length, 8-bit type, 8-bit flags, 31-bit
 * stream identifier). Implements payload framing for all RFC 9113 frame
 * types, connection stream-id and length validation, SETTINGS pair
 * application, connection-level flow-control accounting and strict error
 * reporting (H2Frame return contract: 1 parsed, 0 incomplete, -1 error).
 * Outbound builders serialize HEADERS/CONTINUATION, SETTINGS, PING, RST_STREAM,
 * GOAWAY and WINDOW_UPDATE frames. HPACK coding lives in src/hpack.c (RFC 7541).
 */
#define _GNU_SOURCE
#include "http2.h"

#include <stdlib.h>
#include <string.h>

static uint32_t read_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static uint32_t read_be31(const uint8_t *p) {
    return ((uint32_t)(p[0] & 0x7fu) << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void put_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void put_be31(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0x7fu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static int set_err(H2Conn *h2, uint32_t code, uint32_t stream_id, int is_stream) {
    h2->last_error = code;
    h2->err_stream_id = stream_id;
    h2->err_is_stream = is_stream;
    return -1;
}

static int parse_priority_fields(const uint8_t *p, H2Frame *out) {
    uint32_t dep = read_be31(p);
    out->priority_exclusive = (p[0] & 0x80u) != 0;
    out->priority_dep = dep;
    out->priority_weight = p[4];
    if (dep == out->stream_id) return -1; /* self-dependency */
    return 0;
}

static int apply_settings_pair(H2Conn *h2, uint16_t id, uint32_t val) {
    switch (id) {
    case H2_SETTINGS_HEADER_TABLE_SIZE: {
        size_t old_max = hpack_table_max_size(&h2->hpack_enc);
        h2->peer_header_table_size = val;
        hpack_set_max_table_size(&h2->hpack_enc, val);
        if (hpack_table_max_size(&h2->hpack_enc) < old_max)
            h2->enc_table_size_dirty = 1;
        return 0;
    }
    case H2_SETTINGS_ENABLE_PUSH:
        /* RFC 9113 §6.5.2: clients may send 0 or 1 (their willingness to
         * receive push); any other value is PROTOCOL_ERROR. Servers never
         * send 1 (enforced in our settings builder by omitting it). */
        if (val > 1) return -1;
        h2->peer_enable_push = (int)val;
        return 0;
    case H2_SETTINGS_MAX_CONCURRENT_STREAMS:
        h2->peer_max_concurrent_streams = val;
        return 0;
    case H2_SETTINGS_INITIAL_WINDOW_SIZE: {
        int64_t delta;
        if (val > H2_MAX_WINDOW_SIZE) return 1; /* FLOW_CONTROL_ERROR */
        delta = (int64_t)val - (int64_t)h2->peer_initial_window_size;
        h2->peer_initial_window_size = val;
        h2->stream_window_delta += delta;
        return 0;
    }
    case H2_SETTINGS_MAX_FRAME_SIZE:
        if (val < H2_DEFAULT_MAX_FRAME_SIZE || val > H2_MAX_FRAME_SIZE_LIMIT)
            return -1;
        h2->peer_max_frame_size = val;
        return 0;
    case H2_SETTINGS_MAX_HEADER_LIST_SIZE:
        h2->peer_max_header_list_size = val;
        return 0;
    case H2_SETTINGS_ENABLE_CONNECT_PROTOCOL:
        /* RFC 8441 §3: 0 or 1, and sender MUST NOT revert 1 -> 0. */
        if (val > 1 || (h2->peer_enable_connect_protocol && val == 0))
            return -1;
        h2->peer_enable_connect_protocol = (int)val;
        return 0;
    default:
        /* Unknown settings MUST be ignored (RFC 9113 §6.5.2). */
        return 0;
    }
}

int http2_frame_parse(struct H2Conn *h2, const uint8_t *data, size_t len,
                      size_t *consumed, H2Frame *out) {
    uint32_t plen, stream_id;
    uint8_t type, flags;
    const uint8_t *payload;
    size_t total;

    if (!consumed || !out) return -1;
    *consumed = 0;
    if (!h2 || !data) return -1;
    if (len < H2_FRAME_HEADER_LEN) return 0; /* incomplete header */

    plen = read_be24(data);
    type = data[3];
    flags = data[4];
    stream_id = ((uint32_t)(data[5] & 0x7fu) << 24) | ((uint32_t)data[6] << 16) |
                ((uint32_t)data[7] << 8) | data[8];

    /* Enforce our advertised max frame size immediately on header receipt. */
    if (plen > h2->local_max_frame_size || plen > H2_MAX_FRAME_SIZE_LIMIT)
        return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);

    total = H2_FRAME_HEADER_LEN + (size_t)plen;
    if (len < total) return 0; /* incomplete payload */

    memset(out, 0, sizeof(*out));
    out->type = type;
    out->flags = flags;
    out->stream_id = stream_id;
    out->payload = data + H2_FRAME_HEADER_LEN;
    out->payload_len = plen;
    payload = out->payload;
    h2->stream_window_delta = 0;

    switch (type) {
    case H2_FRAME_DATA:
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->end_stream = (flags & H2_FLAG_END_STREAM) != 0;
        if (flags & H2_FLAG_PADDED) {
            size_t pad;
            if (plen < 1) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            pad = payload[0];
            if (pad + 1 > plen) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            out->padded = 1;
            out->pad_len = pad;
            out->data = payload + 1;
            out->data_len = plen - 1 - pad;
        } else {
            out->data = payload;
            out->data_len = plen;
        }
        break;

    case H2_FRAME_HEADERS: {
        size_t off = 0, pad = 0;
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->end_stream = (flags & H2_FLAG_END_STREAM) != 0;
        out->end_headers = (flags & H2_FLAG_END_HEADERS) != 0;
        if (flags & H2_FLAG_PADDED) {
            if (plen < 1) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            out->padded = 1;
            pad = payload[0];
            out->pad_len = pad;
            off = 1;
        }
        if (flags & H2_FLAG_PRIORITY) {
            if (plen - off < 5 || pad > plen - off - 5)
                return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            if (parse_priority_fields(payload + off, out))
                return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            off += 5;
        }
        if (off + pad > plen) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->hdr_block = payload + off;
        out->hdr_block_len = plen - off - pad;
        break;
    }

    case H2_FRAME_PRIORITY:
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        if (plen != 5) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        if (parse_priority_fields(payload, out))
            return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        break;

    case H2_FRAME_RST_STREAM:
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        if (plen != 4) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        out->error_code = read_be32(payload);
        break;

    case H2_FRAME_SETTINGS: {
        size_t i;
        if (stream_id != 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->ack = (flags & H2_FLAG_ACK) != 0;
        if (out->ack) {
            if (plen != 0) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
            if (h2->settings_ack_pending) h2->settings_ack_pending--;
            break;
        }
        if (plen % 6 != 0) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        for (i = 0; i < plen; i += 6) {
            uint16_t id = (uint16_t)((payload[i] << 8) | payload[i + 1]);
            uint32_t val = read_be32(payload + i + 2);
            int rc;
            if (i == 0) {
                out->setting_id = id;
                out->setting_value = val;
            }
            rc = apply_settings_pair(h2, id, val);
            if (rc < 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
            if (rc > 0) return set_err(h2, H2_ERR_FLOW_CONTROL_ERROR, 0, 0);
        }
        h2->settings_received = 1;
        h2->settings_ack_pending++;
        break;
    }

    case H2_FRAME_PUSH_PROMISE:
        /* Server MUST NOT receive PUSH_PROMISE (RFC 9113 §6.6). */
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);

    case H2_FRAME_PING:
        if (stream_id != 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        if (plen != 8) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        out->ack = (flags & H2_FLAG_ACK) != 0;
        break;

    case H2_FRAME_GOAWAY:
        if (stream_id != 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        if (plen < 8) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        out->goaway_last_stream = read_be31(payload);
        out->error_code = read_be32(payload + 4);
        h2->goaway_received = 1;
        h2->goaway_last_stream_id = out->goaway_last_stream;
        break;

    case H2_FRAME_WINDOW_UPDATE: {
        uint32_t incr;
        if (plen != 4) return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        incr = read_be31(payload);
        out->window_increment = incr;
        if (incr == 0)
            return set_err(h2, H2_ERR_PROTOCOL_ERROR, stream_id, stream_id != 0);
        if (stream_id == 0) {
            if ((uint64_t)h2->connection_window + incr > H2_MAX_WINDOW_SIZE)
                return set_err(h2, H2_ERR_FLOW_CONTROL_ERROR, 0, 0);
            h2->connection_window += incr;
        }
        break;
    }

    case H2_FRAME_CONTINUATION:
        if (stream_id == 0) return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->end_headers = (flags & H2_FLAG_END_HEADERS) != 0;
        out->hdr_block = payload;
        out->hdr_block_len = plen;
        break;

    case H2_FRAME_PRIORITY_UPDATE:
        /* RFC 9218 §7.1: Prioritized Element ID (31 bits) + Priority Field
         * Value ASCII string; only sent on stream 0. */
        if (stream_id != 0)
            return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        if (plen < 4)
            return set_err(h2, H2_ERR_FRAME_SIZE_ERROR, 0, 0);
        out->priority_element = read_be31(payload);
        if (out->priority_element == 0)
            return set_err(h2, H2_ERR_PROTOCOL_ERROR, 0, 0);
        out->priority_field = payload + 4;
        out->priority_field_len = plen - 4;
        break;

    default:
        /* Unknown frame types MUST be ignored (RFC 9113 §4.1). */
        break;
    }

    *consumed = total;
    return 1;
}

unsigned http2_last_error(const struct H2Conn *h2) {
    return h2 ? h2->last_error : 0;
}

int http2_preface_partial(const uint8_t *data, size_t len) {
    size_t n;
    if (!data && len) return -1;
    n = len < H2_PREFACE_LEN ? len : H2_PREFACE_LEN;
    if (n && memcmp(data, H2_PREFACE, n) != 0) return -1;
    return len >= H2_PREFACE_LEN ? 1 : 0;
}

struct H2Conn *http2_conn_create(unsigned max_streams, size_t max_header_list) {
    struct H2Conn *h2 = calloc(1, sizeof(*h2));
    if (!h2) return NULL;
    h2->max_streams = max_streams ? max_streams : 100;
    h2->max_header_list = max_header_list ? max_header_list : 65536;
    h2->local_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    h2->peer_initial_window_size = H2_DEFAULT_WINDOW_SIZE;
    h2->peer_max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    h2->peer_max_concurrent_streams = UINT32_MAX;
    h2->peer_header_table_size = 4096;
    h2->peer_enable_push = 1;
    h2->peer_max_header_list_size = 0;
    h2->connection_window = H2_DEFAULT_WINDOW_SIZE;
    h2->recv_connection_window = H2_DEFAULT_WINDOW_SIZE;
    h2->goaway_last_stream_id = 0x7fffffffu;
    hpack_init(&h2->hpack, 4096);         /* our SETTINGS_HEADER_TABLE_SIZE */
    hpack_init(&h2->hpack_enc, 4096);     /* peer default 4096 */
    return h2;
}

void http2_conn_destroy(struct H2Conn *h2) {
    if (!h2) return;
    hpack_destroy(&h2->hpack);
    hpack_destroy(&h2->hpack_enc);
    free(h2);
}

/* ---------- outbound frame builders ---------- */

int http2_pack_frame(Buffer *out, uint8_t type, uint8_t flags,
                     uint32_t stream_id, const void *payload, size_t len) {
    uint8_t hdr[H2_FRAME_HEADER_LEN];
    if (!out || len > H2_MAX_FRAME_SIZE_LIMIT || (stream_id & 0x80000000u))
        return -1;
    put_be24(hdr, (uint32_t)len);
    hdr[3] = type;
    hdr[4] = flags;
    hdr[5] = (uint8_t)((stream_id >> 24) & 0x7fu);
    hdr[6] = (uint8_t)((stream_id >> 16) & 0xffu);
    hdr[7] = (uint8_t)((stream_id >> 8) & 0xffu);
    hdr[8] = (uint8_t)(stream_id & 0xffu);
    if (buffer_append(out, hdr, sizeof(hdr))) return -1;
    if (len && !payload) return -1;
    return len ? buffer_append(out, payload, len) : 0;
}

int http2_pack_settings(Buffer *out, const uint16_t *ids,
                        const uint32_t *values, size_t count) {
    Buffer payload = {0};
    size_t i;
    int rc;
    if (!out || count > (H2_DEFAULT_MAX_FRAME_SIZE / 6) || (count && !ids))
        return -1;
    for (i = 0; i < count; i++) {
        uint8_t pair[6];
        put_be16(pair, ids[i]);
        put_be32(pair + 2, values[i]);
        if (buffer_append(&payload, pair, sizeof(pair))) {
            buffer_free(&payload);
            return -1;
        }
    }
    rc = http2_pack_frame(out, H2_FRAME_SETTINGS, 0, 0, payload.data, payload.len);
    buffer_free(&payload);
    return rc;
}

int http2_pack_ping(Buffer *out, int ack, const uint8_t payload[8]) {
    if (!payload) return -1;
    return http2_pack_frame(out, H2_FRAME_PING, ack ? H2_FLAG_ACK : 0, 0,
                            payload, 8);
}

int http2_pack_rst_stream(Buffer *out, uint32_t stream_id, uint32_t error_code) {
    uint8_t buf[4];
    put_be32(buf, error_code);
    return http2_pack_frame(out, H2_FRAME_RST_STREAM, 0, stream_id, buf, 4);
}

int http2_pack_goaway(Buffer *out, uint32_t last_stream_id,
                      uint32_t error_code, const char *debug, size_t debug_len) {
    Buffer payload = {0};
    uint8_t hdr[8];
    int rc;
    if (debug_len > H2_DEFAULT_MAX_FRAME_SIZE - 8) return -1;
    put_be31(hdr, last_stream_id);
    hdr[0] = (uint8_t)(((last_stream_id & 0x7fffffffu) >> 24));
    put_be32(hdr + 4, error_code);
    if (buffer_append(&payload, hdr, 8) ||
        (debug_len && buffer_append(&payload, debug, debug_len))) {
        buffer_free(&payload);
        return -1;
    }
    rc = http2_pack_frame(out, H2_FRAME_GOAWAY, 0, 0, payload.data, payload.len);
    buffer_free(&payload);
    return rc;
}

int http2_pack_window_update(Buffer *out, uint32_t stream_id, uint32_t increment) {
    uint8_t buf[4];
    if (increment == 0 || increment > H2_MAX_WINDOW_SIZE) return -1;
    put_be31(buf, increment);
    buf[0] = (uint8_t)((increment >> 24) & 0x7fu);
    return http2_pack_frame(out, H2_FRAME_WINDOW_UPDATE, 0, stream_id, buf, 4);
}

int http2_pack_headers(Hpack *enc, Buffer *out, uint32_t stream_id,
                       int end_stream, const HpackField *fields,
                       size_t field_count, size_t max_frame_size,
                       int use_huffman) {
    Buffer block = {0};
    size_t off = 0;
    int first = 1, rc = -1;
    if (!enc || !out || stream_id == 0 || (stream_id & 0x80000000u)) return -1;
    if (max_frame_size < H2_DEFAULT_MAX_FRAME_SIZE)
        max_frame_size = H2_DEFAULT_MAX_FRAME_SIZE;
    if (max_frame_size > H2_MAX_FRAME_SIZE_LIMIT)
        max_frame_size = H2_MAX_FRAME_SIZE_LIMIT;
    if (hpack_encode(&block, enc, fields, field_count, use_huffman)) {
        buffer_free(&block);
        return -1;
    }
    while (first || off < block.len) {
        size_t n = block.len - off;
        uint8_t flags = 0;
        uint8_t type = first ? H2_FRAME_HEADERS : H2_FRAME_CONTINUATION;
        if (n > max_frame_size) n = max_frame_size;
        if (first && end_stream) flags |= H2_FLAG_END_STREAM;
        if (off + n == block.len) flags |= H2_FLAG_END_HEADERS;
        if (http2_pack_frame(out, type, flags, stream_id,
                             block.data ? block.data + off : NULL, n))
            goto done;
        off += n;
        first = 0;
    }
    rc = 0;

done:
    buffer_free(&block);
    return rc;
}
