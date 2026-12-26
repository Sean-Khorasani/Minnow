/* HTTP/3 (RFC 9114) and QPACK integration.
 *
 * The connection object is transport-agnostic: callers feed stream bytes in
 * arbitrary STREAM-frame order via h3_conn_on_stream() and provide a
 * send_stream callback for responses and server unidirectional streams.
 * Server control streams (control + QPACK encoder/decoder) are emitted by
 * h3_conn_start() once 1-RTT keys are available.
 */
#include "http3.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define H3_MAX_STREAMS      64
#define H3_MAX_HEADERS      64
#define H3_FIELD_SECTION_MAX (64u * 1024u)
/* Must hold a complete incoming DATA frame (up to the 1 MiB request body
 * limit) in addition to any pending frame header. */
#define H3_STREAM_RX_MAX    (2u * 1024u * 1024u)
#define H3_OOO_MAX_CHUNKS   256
#define H3_OOO_MAX_BYTES    (2u * 1024u * 1024u)
#define H3_REQ_BODY_MAX     (1024u * 1024u)

/* ---------- QUIC variable-length integers (RFC 9000 §16) ---------- */

size_t h3_varint_len(uint64_t value) {
    if (value < 64) return 1;
    if (value < 16384) return 2;
    if (value < 1073741824ULL) return 4;
    if (value < ((uint64_t)1 << 62)) return 8;
    return 0;
}

int h3_varint_encode(uint8_t *out, size_t cap, uint64_t value) {
    size_t n = h3_varint_len(value);
    size_t i;
    if (!out || n == 0 || cap < n) return -1;
    if (n == 1) {
        out[0] = (uint8_t)value;
    } else if (n == 2) {
        out[0] = (uint8_t)(0x40u | (value >> 8));
        out[1] = (uint8_t)value;
    } else if (n == 4) {
        out[0] = (uint8_t)(0x80u | (value >> 24));
        out[1] = (uint8_t)(value >> 16);
        out[2] = (uint8_t)(value >> 8);
        out[3] = (uint8_t)value;
    } else {
        out[0] = (uint8_t)(0xc0u | (value >> 56));
        for (i = 1; i < 8; i++) out[i] = (uint8_t)(value >> ((7 - i) * 8));
    }
    return (int)n;
}

int h3_varint_decode(const uint8_t *buf, size_t len, uint64_t *value,
                     size_t *consumed) {
    unsigned prefix;
    size_t n, i;
    uint64_t v;
    if (!buf || !value || !consumed || len == 0) return 1;
    prefix = (unsigned)(buf[0] >> 6);
    n = (size_t)1 << prefix;
    if (len < n) return 1;
    v = (uint64_t)(buf[0] & 0x3fu);
    for (i = 1; i < n; i++) v = (v << 8) | buf[i];
    *value = v;
    *consumed = n;
    return 0;
}

/* ---------- frames ---------- */

int h3_frame_decode(const uint8_t *buf, size_t len, H3Frame *out,
                    size_t *consumed) {
    uint64_t type = 0, plen = 0;
    size_t ct = 0, cl = 0, hdr;
    int r;
    if (!buf || !out || !consumed) return -1;
    r = h3_varint_decode(buf, len, &type, &ct);
    if (r == 1) return 1;
    if (r < 0) return -1;
    r = h3_varint_decode(buf + ct, len - ct, &plen, &cl);
    if (r == 1) return 1;
    if (r < 0) return -1;
    hdr = ct + cl;
    if (plen > (uint64_t)(len - hdr)) return 1;
    out->type = type;
    out->payload = buf + hdr;
    out->payload_len = (size_t)plen;
    *consumed = hdr + (size_t)plen;
    return 0;
}

int h3_frame_encode(Buffer *out, uint64_t type,
                    const uint8_t *payload, size_t payload_len) {
    uint8_t hdr[16];
    int nt, nl;
    if (!out || (!payload && payload_len)) return -1;
    if (payload_len > ((uint64_t)1 << 62) - 1) return -1;
    nt = h3_varint_encode(hdr, sizeof(hdr), type);
    if (nt < 0) return -1;
    nl = h3_varint_encode(hdr + nt, sizeof(hdr) - (size_t)nt,
                          (uint64_t)payload_len);
    if (nl < 0) return -1;
    if (buffer_append(out, hdr, (size_t)nt + (size_t)nl) != 0) return -1;
    if (payload_len && buffer_append(out, payload, payload_len) != 0)
        return -1;
    return 0;
}

/* ---------- SETTINGS ---------- */

void h3_settings_defaults(H3Settings *s) {
    if (!s) return;
    memset(s, 0, sizeof(*s));
}

static int h3_put_setting(Buffer *payload, uint64_t id, uint64_t value) {
    uint8_t buf[16];
    int n = h3_varint_encode(buf, sizeof(buf), id);
    if (n < 0) return -1;
    if (buffer_append(payload, buf, (size_t)n) != 0) return -1;
    n = h3_varint_encode(buf, sizeof(buf), value);
    if (n < 0) return -1;
    return buffer_append(payload, buf, (size_t)n);
}

int h3_settings_encode_frame(Buffer *out, const H3Settings *s) {
    Buffer payload = {0};
    int r;
    if (!out || !s) return -1;
    if (h3_put_setting(&payload, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                       s->qpack_max_table_capacity) != 0 ||
        h3_put_setting(&payload, H3_SETTINGS_QPACK_BLOCKED_STREAMS,
                       s->qpack_blocked_streams) != 0)
        goto fail;
    if (s->has_max_field_section_size &&
        h3_put_setting(&payload, H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
                       s->max_field_section_size) != 0)
        goto fail;
    if (s->enable_connect_protocol &&
        h3_put_setting(&payload, H3_SETTINGS_ENABLE_CONNECT_PROTOCOL,
                       s->enable_connect_protocol) != 0)
        goto fail;
    if (s->h3_datagram &&
        h3_put_setting(&payload, H3_SETTINGS_H3_DATAGRAM,
                       s->h3_datagram) != 0)
        goto fail;
    if (s->enable_webtransport &&
        h3_put_setting(&payload, H3_SETTINGS_WT_ENABLED,
                       s->enable_webtransport) != 0)
        goto fail;
    if (s->wt_initial_max_streams_uni &&
        h3_put_setting(&payload, H3_SETTINGS_WT_INITIAL_MAX_STREAMS_UNI,
                       s->wt_initial_max_streams_uni) != 0)
        goto fail;
    if (s->wt_initial_max_streams_bidi &&
        h3_put_setting(&payload, H3_SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI,
                       s->wt_initial_max_streams_bidi) != 0)
        goto fail;
    if (s->wt_initial_max_data &&
        h3_put_setting(&payload, H3_SETTINGS_WT_INITIAL_MAX_DATA,
                       s->wt_initial_max_data) != 0)
        goto fail;
    /* RFC 9114 §7.2.4.1: include at least one reserved ("grease") setting. */
    if (h3_put_setting(&payload, 0x21u, 0) != 0) goto fail;
    r = h3_frame_encode(out, H3_FRAME_SETTINGS, (const uint8_t *)payload.data, payload.len);
    buffer_free(&payload);
    return r;
fail:
    buffer_free(&payload);
    return -1;
}

uint64_t h3_settings_parse(const uint8_t *payload, size_t len,
                           H3Settings *out) {
    H3Settings s;
    size_t pos = 0;
    uint64_t seen[64];
    size_t nseen = 0;
    if (!out || (!payload && len)) return H3_ERR_FRAME_ERROR;
    h3_settings_defaults(&s);
    while (pos < len) {
        uint64_t id = 0, val = 0;
        size_t ct = 0, cv = 0;
        size_t i;
        int dup = 0;
        if (h3_varint_decode(payload + pos, len - pos, &id, &ct) != 0)
            return H3_ERR_FRAME_ERROR;
        pos += ct;
        if (h3_varint_decode(payload + pos, len - pos, &val, &cv) != 0)
            return H3_ERR_FRAME_ERROR;
        pos += cv;
        for (i = 0; i < nseen; i++)
            if (seen[i] == id) { dup = 1; break; }
        if (dup) return H3_ERR_SETTINGS_ERROR;
        if (nseen >= sizeof(seen) / sizeof(seen[0])) return H3_ERR_SETTINGS_ERROR;
        seen[nseen++] = id;
        switch (id) {
        case H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY:
            s.qpack_max_table_capacity = val;
            break;
        case H3_SETTINGS_QPACK_BLOCKED_STREAMS:
            s.qpack_blocked_streams = val;
            break;
        case H3_SETTINGS_MAX_FIELD_SECTION_SIZE:
            s.max_field_section_size = val;
            s.has_max_field_section_size = 1;
            break;
        case H3_SETTINGS_ENABLE_CONNECT_PROTOCOL:
            if (val > 1) return H3_ERR_SETTINGS_ERROR;
            s.enable_connect_protocol = val;
            break;
        case H3_SETTINGS_H3_DATAGRAM:
            if (val > 1) return H3_ERR_SETTINGS_ERROR;
            s.h3_datagram = val;
            break;
        case H3_SETTINGS_WT_ENABLED:
            if (val > 1) return H3_ERR_SETTINGS_ERROR;
            s.enable_webtransport = val;
            break;
        case H3_SETTINGS_WT_INITIAL_MAX_STREAMS_UNI:
            s.wt_initial_max_streams_uni = val;
            break;
        case H3_SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI:
            s.wt_initial_max_streams_bidi = val;
            break;
        case H3_SETTINGS_WT_INITIAL_MAX_DATA:
            s.wt_initial_max_data = val;
            break;
        /* HTTP/2 settings without HTTP/3 equivalents (RFC 9114 §7.2.4.1). */
        case 0x02: case 0x03: case 0x04: case 0x05:
            return H3_ERR_SETTINGS_ERROR;
        default:
            /* Unknown/reserved settings are ignored. */
            break;
        }
    }
    *out = s;
    return 0;
}

/* ---------- connection / streams ---------- */

typedef struct {
    uint64_t off;
    size_t len;
    uint8_t *data;
} H3Chunk;

enum {
    H3_KIND_UNI_UNKNOWN = 0,
    H3_KIND_CONTROL = 1,
    H3_KIND_QPACK_ENC = 2,
    H3_KIND_QPACK_DEC = 3,
    H3_KIND_REQUEST = 6,
    H3_KIND_IGNORE = 7,
    H3_KIND_WT_BIDI = 8,
    H3_KIND_WT_UNI = 9
};

typedef struct {
    int in_use;
    uint64_t id;
    int is_uni;
    int kind;
    int kind_done;
    int finished;
    int has_fin;
    uint64_t fin_size;
    uint64_t in_off;
    Buffer in;
    H3Chunk *ooo;
    size_t ooo_count;
    size_t ooo_cap;
    size_t ooo_bytes;
    int got_settings;
    int req_headers_done;
    int req_trailers_done;
    int req_served;
    HHeader *req_headers;
    size_t req_header_count;
    const char *method;
    size_t method_len;
    const char *scheme;
    size_t scheme_len;
    const char *authority;
    size_t authority_len;
    const char *path;
    size_t path_len;
    const char *protocol;
    size_t protocol_len;
    int is_connect;
    int is_wt_connect;
    int wt_active;
    int wt_wait_settings;
    int wt_close_recv;
    int wt_sig_done;
    int wt_session_active;
    int wt_fin_notified;
    int wt_accounted;         /* incoming WT stream already counted */
    int outgoing;             /* server-initiated WebTransport stream */
    uint64_t wt_session;
    int has_content_length;
    uint64_t content_length;
    Buffer req_body;
    HHeader *req_trailers;    /* decoded request trailer section */
    size_t req_trailer_count;
    Buffer capsule_buf;
    int req_deferred;         /* serve() returned H3_SERVE_DEFERRED */
    int resp_started;         /* response HEADERS queued */
    int resp_trailers_done;
    int resp_body_fd;         /* streaming response body source (owned) */
    uint64_t resp_body_off;
    uint64_t resp_body_len;
} H3Stream;

/* WebTransport session state (draft-ietf-webtrans-http3-17): peer-granted
 * limits govern server-initiated streams/data (tx_*), local SETTINGS limits
 * govern client-initiated streams/data (rx_*). Capsules update tx_* limits. */
typedef struct {
    uint64_t id;
    int active;
    uint64_t tx_max_bidi, tx_max_uni, tx_max_data;
    uint64_t tx_bidi, tx_uni, tx_data;
    uint64_t rx_max_bidi, rx_max_uni, rx_max_data;
    uint64_t rx_bidi, rx_uni, rx_data;
} H3WtSession;

struct H3Conn {
    H3Callbacks cb;
    H3Settings local;
    H3Settings peer;
    int peer_settings_received;
    QpackDecoder qdec;
    QpackEncoder qenc;
    uint64_t error;
    int started;
    uint64_t ctrl_id;
    uint64_t qenc_id;
    uint64_t qdec_id;
    int goaway_sent;
    uint64_t goaway_last_id;
    uint64_t max_req_stream_id;
    int peer_goaway;
    uint64_t peer_goaway_last_id;
    int seen_client_control;
    int seen_client_qenc;
    int seen_client_qdec;
    int has_max_push_id;
    uint64_t max_push_id;
    H3WtSession wt_sessions[8];
    size_t wt_session_count;
    uint64_t next_wt_bidi_id;
    uint64_t next_wt_uni_id;
    uint64_t body_mask;      /* bit i = streams[i].resp_body_fd >= 0 */
    Buffer hdr_qsec;         /* reusable response QPACK section scratch */
    Buffer hdr_out;          /* reusable response HEADERS/DATA frame scratch */
    H3Stream streams[H3_MAX_STREAMS];
};

static uint64_t h3_fail(H3Conn *h3, uint64_t code) {
    if (!h3->error) h3->error = code;
    return h3->error;
}

static uint64_t h3_send(H3Conn *h3, uint64_t id, const uint8_t *data,
                        size_t len, int fin) {
    if (h3->error) return h3->error;
    if (!h3->cb.send_stream) return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (h3->cb.send_stream(h3->cb.arg, id, data, len, fin) != 0)
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    return 0;
}

static void h3_flush_encoder_stream(H3Conn *h3) {
    Buffer b = {0};
    if (!h3 || !h3->started || !h3->qenc_id || h3->error) return;
    if (qpack_encoder_take_stream(&h3->qenc, &b) != 0 || !b.len) {
        buffer_free(&b);
        return;
    }
    (void)h3_send(h3, h3->qenc_id, (const uint8_t *)b.data, b.len, 0);
    buffer_free(&b);
}

H3Conn *h3_conn_new(const H3Callbacks *cb, const H3Settings *local_settings) {
    H3Conn *h3;
    if (!cb) return NULL;
    h3 = mf_aligned_calloc(64, sizeof(*h3));
    if (!h3) return NULL;
    h3->cb = *cb;
    if (local_settings) h3->local = *local_settings;
    else h3_settings_defaults(&h3->local);
    h3_settings_defaults(&h3->peer);
    qpack_decoder_init(&h3->qdec, (size_t)h3->local.qpack_max_table_capacity);
    qpack_encoder_init(&h3->qenc);
    h3->next_wt_bidi_id = 1;
    h3->next_wt_uni_id = 15; /* 3,7,11 are server control/QPACK streams */
    for (size_t i = 0; i < H3_MAX_STREAMS; i++)
        h3->streams[i].resp_body_fd = -1;
    return h3;
}

void h3_conn_destroy(H3Conn *h3) {
    size_t i, j;
    if (!h3) return;
    buffer_free(&h3->hdr_qsec);
    buffer_free(&h3->hdr_out);
    for (i = 0; i < H3_MAX_STREAMS; i++) {
        H3Stream *st = &h3->streams[i];
        if (!st->in_use) continue;
        buffer_free(&st->in);
        buffer_free(&st->req_body);
        buffer_free(&st->capsule_buf);
        for (j = 0; j < st->ooo_count; j++) free(st->ooo[j].data);
        free(st->ooo);
        if (st->resp_body_fd >= 0) close(st->resp_body_fd);
        if (st->req_headers) {
            hpack_headers_free(st->req_headers, st->req_header_count);
            free(st->req_headers);
        }
        if (st->req_trailers) {
            hpack_headers_free(st->req_trailers, st->req_trailer_count);
            free(st->req_trailers);
        }
    }
    qpack_decoder_destroy(&h3->qdec);
    qpack_encoder_destroy(&h3->qenc);
    free(h3);
}

uint64_t h3_conn_start(H3Conn *h3) {
    Buffer ctrl = {0}, settings = {0};
    uint8_t b;
    uint64_t rc;
    if (!h3) return H3_ERR_INTERNAL_ERROR;
    if (h3->error) return h3->error;
    if (h3->started) return 0;
    h3->ctrl_id = 3;
    h3->qenc_id = 7;
    h3->qdec_id = 11;
    if (h3_settings_encode_frame(&settings, &h3->local) != 0) {
        buffer_free(&settings);
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    }
    b = H3_STREAM_CONTROL;
    if (buffer_append(&ctrl, &b, 1) != 0 ||
        buffer_append(&ctrl, settings.data, settings.len) != 0) {
        buffer_free(&settings);
        buffer_free(&ctrl);
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    }
    buffer_free(&settings);
    rc = h3_send(h3, h3->ctrl_id, (const uint8_t *)ctrl.data, ctrl.len, 0);
    buffer_free(&ctrl);
    if (rc) return rc;
    b = H3_STREAM_QPACK_ENCODER;
    rc = h3_send(h3, h3->qenc_id, &b, 1, 0);
    if (rc) return rc;
    b = H3_STREAM_QPACK_DECODER;
    rc = h3_send(h3, h3->qdec_id, &b, 1, 0);
    if (rc) return rc;
    h3->started = 1;
    h3_flush_encoder_stream(h3);
    return 0;
}

static H3Stream *h3_find_stream(H3Conn *h3, uint64_t id) {
    size_t i;
    for (i = 0; i < H3_MAX_STREAMS; i++)
        if (h3->streams[i].in_use && h3->streams[i].id == id)
            return &h3->streams[i];
    return NULL;
}

static void h3_body_fd_set(H3Conn *h3, H3Stream *st, int fd) {
    size_t idx = (size_t)(st - h3->streams);
    if (idx < H3_MAX_STREAMS) {
        if (fd >= 0) h3->body_mask |= 1ULL << idx;
        else h3->body_mask &= ~(1ULL << idx);
    }
    st->resp_body_fd = fd;
}

static void h3_stream_clear(H3Stream *st) {
    size_t j;
    if (!st) return;
    if (st->resp_body_fd >= 0) close(st->resp_body_fd);
    if (st->req_headers) {
        hpack_headers_free(st->req_headers, st->req_header_count);
        free(st->req_headers);
    }
    if (st->req_trailers) {
        hpack_headers_free(st->req_trailers, st->req_trailer_count);
        free(st->req_trailers);
    }
    buffer_free(&st->in);
    buffer_free(&st->req_body);
    buffer_free(&st->capsule_buf);
    for (j = 0; j < st->ooo_count; j++) free(st->ooo[j].data);
    free(st->ooo);
    memset(st, 0, sizeof(*st));
}

static H3Stream *h3_get_stream(H3Conn *h3, uint64_t id, int is_uni) {
    H3Stream *st = h3_find_stream(h3, id);
    size_t i, victim = SIZE_MAX;
    if (st) return st;
    for (i = 0; i < H3_MAX_STREAMS; i++) {
        if (!h3->streams[i].in_use) {
            victim = i;
            break;
        }
        if (victim == SIZE_MAX && h3->streams[i].finished) victim = i;
    }
    if (victim == SIZE_MAX) {
        /* Reclaim a stream that already completed its request/response so
         * a long-lived HTTP/3 connection is not capped at 64 streams. */
        for (i = 0; i < H3_MAX_STREAMS; i++) {
            if (h3->streams[i].in_use && h3->streams[i].finished) {
                victim = i;
                break;
            }
        }
    }
    if (victim == SIZE_MAX) return NULL;
    st = &h3->streams[victim];
    h3_stream_clear(st);
    h3->body_mask &= ~(1ULL << victim);
    st->in_use = 1;
    st->id = id;
    st->is_uni = is_uni;
    st->kind = is_uni ? H3_KIND_UNI_UNKNOWN : H3_KIND_REQUEST;
    st->resp_body_fd = -1;
    return st;
}

static void h3_stream_consume(H3Stream *st, size_t n) {
    if (n == 0) return;
    if (n > st->in.len) n = st->in.len;
    st->in_off += n;
    if (n < st->in.len)
        memmove(st->in.data, st->in.data + n, st->in.len - n);
    st->in.len -= n;
}

/* Add stream bytes, handling overlap/duplicates and out-of-order chunks. */
static uint64_t h3_stream_add_data(H3Conn *h3, H3Stream *st, uint64_t off,
                                   const uint8_t *data, size_t len) {
    uint64_t expected = st->in_off + st->in.len;
    (void)h3;
    if (len == 0) return 0;
    if (off > UINT64_MAX - len) return H3_ERR_FRAME_ERROR;
    if (st->has_fin && off + len > st->fin_size)
        return H3_ERR_GENERAL_PROTOCOL_ERROR;
    if (off + len <= expected) return 0; /* duplicate */
    if (off < expected) {
        size_t skip = (size_t)(expected - off);
        data += skip;
        len -= skip;
        off = expected;
    }
    /* Trim any prefix already covered by an out-of-order chunk. */
    for (;;) {
        size_t i;
        int covered = 0;
        if (len == 0) return 0;
        for (i = 0; i < st->ooo_count; i++) {
            H3Chunk *c = &st->ooo[i];
            uint64_t cend = c->off + c->len;
            if (off >= c->off && off < cend) {
                size_t skip = (size_t)(cend - off);
                if (skip >= len) return 0;
                data += skip;
                len -= skip;
                off += skip;
                covered = 1;
                break;
            }
        }
        if (!covered) break;
    }
    if (off == expected) {
        if (st->in.len > H3_STREAM_RX_MAX - len)
            return H3_ERR_EXCESSIVE_LOAD;
        if (buffer_append(&st->in, data, len) != 0)
            return H3_ERR_INTERNAL_ERROR;
        expected += len;
        while (st->ooo_count) {
            H3Chunk *c = &st->ooo[0];
            uint64_t cend = c->off + c->len;
            if (c->off > expected) break;
            if (cend > expected) {
                size_t skip = (size_t)(expected - c->off);
                size_t add = c->len - skip;
                if (st->in.len > H3_STREAM_RX_MAX - add)
                    return H3_ERR_EXCESSIVE_LOAD;
                if (buffer_append(&st->in, c->data + skip, add) != 0)
                    return H3_ERR_INTERNAL_ERROR;
                expected += add;
            }
            st->ooo_bytes -= c->len;
            free(c->data);
            if (st->ooo_count > 1)
                memmove(st->ooo, st->ooo + 1,
                        (st->ooo_count - 1) * sizeof(*st->ooo));
            st->ooo_count--;
        }
        return 0;
    }
    /* off > expected: buffer out of order */
    if (st->ooo_count >= H3_OOO_MAX_CHUNKS ||
        st->ooo_bytes > H3_OOO_MAX_BYTES - len)
        return H3_ERR_EXCESSIVE_LOAD;
    {
        size_t idx = 0;
        H3Chunk *ch;
        uint8_t *copy = malloc(len);
        if (!copy) return H3_ERR_INTERNAL_ERROR;
        memcpy(copy, data, len);
        while (idx < st->ooo_count && st->ooo[idx].off < off) idx++;
        if (st->ooo_count == st->ooo_cap) {
            size_t newcap = st->ooo_cap ? st->ooo_cap * 2 : 4;
            H3Chunk *ne = realloc(st->ooo, newcap * sizeof(*ne));
            if (!ne) { free(copy); return H3_ERR_INTERNAL_ERROR; }
            st->ooo = ne;
            st->ooo_cap = newcap;
        }
        if (idx < st->ooo_count)
            memmove(st->ooo + idx + 1, st->ooo + idx,
                    (st->ooo_count - idx) * sizeof(*st->ooo));
        ch = &st->ooo[idx];
        ch->off = off;
        ch->len = len;
        ch->data = copy;
        st->ooo_count++;
        st->ooo_bytes += len;
    }
    return 0;
}

/* ---------- WebTransport session helpers ---------- */

static int h3_wt_find_session(const H3Conn *h3, uint64_t id) {
    size_t i;
    if (!h3) return -1;
    for (i = 0; i < h3->wt_session_count; i++)
        if (h3->wt_sessions[i].id == id) return (int)i;
    return -1;
}

static int h3_wt_session_active(const H3Conn *h3, uint64_t id) {
    int i = h3_wt_find_session(h3, id);
    return i >= 0 && h3->wt_sessions[i].active;
}

static H3WtSession *h3_wt_session_ptr(H3Conn *h3, uint64_t id) {
    int i = h3_wt_find_session(h3, id);
    return i >= 0 ? &h3->wt_sessions[i] : NULL;
}

static int h3_wt_register_session(H3Conn *h3, uint64_t id) {
    H3WtSession *ws;
    int i = h3_wt_find_session(h3, id);
    if (i >= 0) {
        ws = &h3->wt_sessions[i];
    } else {
        if (h3->wt_session_count >=
            sizeof(h3->wt_sessions) / sizeof(h3->wt_sessions[0]))
            return -1;
        ws = &h3->wt_sessions[h3->wt_session_count++];
    }
    memset(ws, 0, sizeof(*ws));
    ws->id = id;
    ws->active = 1;
    if (h3->peer_settings_received) {
        ws->tx_max_bidi = h3->peer.wt_initial_max_streams_bidi;
        ws->tx_max_uni = h3->peer.wt_initial_max_streams_uni;
        ws->tx_max_data = h3->peer.wt_initial_max_data;
    }
    ws->rx_max_bidi = h3->local.wt_initial_max_streams_bidi;
    ws->rx_max_uni = h3->local.wt_initial_max_streams_uni;
    ws->rx_max_data = h3->local.wt_initial_max_data;
    return 0;
}

static void h3_wt_deactivate_session(H3Conn *h3, uint64_t id) {
    int i = h3_wt_find_session(h3, id);
    if (i >= 0) h3->wt_sessions[i].active = 0;
}

/* ---------- request header helpers ---------- */

static int h3_name_eq(const HHeader *h, const char *name) {
    size_t n = strlen(name);
    return h->name_len == n && memcmp(h->name, name, n) == 0;
}

static int h3_field_char_ok(unsigned char c) {
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return 1;
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'':
    case '*': case '+': case '-': case '.': case '^': case '_':
    case '`': case '|': case '~':
        return 1;
    default:
        return 0;
    }
}

static int h3_value_ok(const char *v, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (c == '\r' || c == '\n' || c == 0) return 0;
    }
    return 1;
}

static int h3_connection_header(const char *n, size_t nl) {
    static const char *const bad[] = {
        "connection", "keep-alive", "proxy-connection",
        "transfer-encoding", "upgrade"
    };
    size_t i;
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t bl = strlen(bad[i]);
        if (nl == bl && memcmp(n, bad[i], bl) == 0) return 1;
    }
    return 0;
}

static int h3_validate_trailers(const HHeader *hdrs, size_t count) {
    size_t i;
    for (i = 0; i < count; i++) {
        const HHeader *h = &hdrs[i];
        size_t j;
        if (h->name_len == 0 || h->name[0] == ':') return -1;
        for (j = 0; j < h->name_len; j++)
            if (!h3_field_char_ok((unsigned char)h->name[j])) return -1;
        if (h3_connection_header(h->name, h->name_len)) return -1;
        if (!h3_value_ok(h->value ? h->value : "", h->value_len)) return -1;
    }
    return 0;
}

static int h3_parse_u64(const char *s, size_t n, uint64_t *out) {
    size_t i = 0;
    uint64_t v = 0;
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i == n) return -1;
    while (i < n && s[i] >= '0' && s[i] <= '9') {
        unsigned d = (unsigned)(s[i] - '0');
        if (v > (UINT64_MAX - d) / 10) return -1;
        v = v * 10 + d;
        i++;
    }
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    if (i != n) return -1;
    *out = v;
    return 0;
}

static int h3_streq_ci(const char *a, size_t an, const char *b, size_t bn) {
    size_t i;
    if (an != bn) return 0;
    for (i = 0; i < an; i++) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (char)(y + 32);
        if (x != y) return 0;
    }
    return 1;
}

static uint64_t h3_decode_request_headers(H3Conn *h3, H3Stream *st,
                                          const uint8_t *payload, size_t len) {
    HHeader *hdrs;
    size_t cnt = 0, i;
    size_t maxlist = h3->local.has_max_field_section_size
                         ? (size_t)h3->local.max_field_section_size
                         : H3_FIELD_SECTION_MAX;
    const char *host = NULL;
    size_t host_len = 0;
    uint64_t reqic = 0;
    int r;

    if (maxlist == 0 || maxlist > H3_FIELD_SECTION_MAX)
        maxlist = H3_FIELD_SECTION_MAX;
    if (len > H3_FIELD_SECTION_MAX) return H3_ERR_EXCESSIVE_LOAD;
    hdrs = calloc(H3_MAX_HEADERS, sizeof(*hdrs));
    if (!hdrs) return H3_ERR_INTERNAL_ERROR;
    r = qpack_decoder_decode_section(&h3->qdec, payload, len, hdrs,
                                     H3_MAX_HEADERS, &cnt, maxlist, &reqic);
    if (r != 0) {
        if (cnt) hpack_headers_free(hdrs, cnt);
        free(hdrs);
        return H3_ERR_QPACK_DECOMPRESSION_FAILED;
    }
    if (reqic > 0) {
        /* Section Acknowledgement on the server QPACK decoder stream. */
        Buffer ack = {0};
        if (h3->started && h3->qdec_id &&
            qpack_encode_section_ack(&ack, st->id) == 0) {
            uint64_t rc = h3_send(h3, h3->qdec_id, (const uint8_t *)ack.data,
                                  ack.len, 0);
            buffer_free(&ack);
            if (rc) {
                hpack_headers_free(hdrs, cnt);
                free(hdrs);
                return rc;
            }
        } else {
            buffer_free(&ack);
        }
    }
    if (hpack_validate_request(hdrs, cnt, 1) != 0 || cnt == 0) {
        hpack_headers_free(hdrs, cnt);
        free(hdrs);
        return H3_ERR_MESSAGE_ERROR;
    }
    for (i = 0; i < cnt; i++) {
        HHeader *h = &hdrs[i];
        if (h3_name_eq(h, ":method")) {
            st->method = h->value; st->method_len = h->value_len;
        } else if (h3_name_eq(h, ":scheme")) {
            st->scheme = h->value; st->scheme_len = h->value_len;
        } else if (h3_name_eq(h, ":authority")) {
            st->authority = h->value; st->authority_len = h->value_len;
        } else if (h3_name_eq(h, ":path")) {
            st->path = h->value; st->path_len = h->value_len;
        } else if (h3_name_eq(h, ":protocol")) {
            st->protocol = h->value; st->protocol_len = h->value_len;
        } else if (h3_name_eq(h, "content-length")) {
            uint64_t cl;
            if (h3_parse_u64(h->value, h->value_len, &cl) != 0 ||
                (st->has_content_length && st->content_length != cl) ||
                cl > H3_REQ_BODY_MAX) {
                hpack_headers_free(hdrs, cnt);
                free(hdrs);
                return H3_ERR_MESSAGE_ERROR;
            }
            st->has_content_length = 1;
            st->content_length = cl;
        } else if (h3_name_eq(h, "host")) {
            host = h->value;
            host_len = h->value_len;
        }
    }
    /* :authority / Host requirements and agreement (RFC 9114 §4.3.1). */
    if (st->authority && st->authority_len == 0) {
        hpack_headers_free(hdrs, cnt); free(hdrs);
        return H3_ERR_MESSAGE_ERROR;
    }
    if (st->authority && host && !h3_streq_ci(st->authority, st->authority_len,
                                              host, host_len)) {
        hpack_headers_free(hdrs, cnt); free(hdrs);
        return H3_ERR_MESSAGE_ERROR;
    }
    if (!st->authority && host) {
        st->authority = host;
        st->authority_len = host_len;
    }
    if (st->method && st->method_len == 7 &&
        memcmp(st->method, "CONNECT", 7) == 0) {
        st->is_connect = 1;
        if (!st->authority || st->authority_len == 0) {
            hpack_headers_free(hdrs, cnt); free(hdrs);
            return H3_ERR_MESSAGE_ERROR;
        }
        if (st->protocol && st->protocol_len) {
            /* Extended CONNECT (RFC 8441/9220): :scheme/:path/:authority
             * required by hpack_validate_request(...,1). */
            if (!st->scheme || !st->scheme_len ||
                !st->path || !st->path_len) {
                hpack_headers_free(hdrs, cnt); free(hdrs);
                return H3_ERR_MESSAGE_ERROR;
            }
            if (h3_streq_ci(st->protocol, st->protocol_len,
                            "webtransport-h3", 15)) {
                if (!h3_streq_ci(st->scheme, st->scheme_len, "https", 5)) {
                    hpack_headers_free(hdrs, cnt); free(hdrs);
                    return H3_ERR_MESSAGE_ERROR;
                }
                st->is_wt_connect = 1;
            }
        } else if (st->scheme || st->path) {
            /* Plain HTTP/3 CONNECT omits :scheme and :path. */
            hpack_headers_free(hdrs, cnt); free(hdrs);
            return H3_ERR_MESSAGE_ERROR;
        }
    } else {
        if (st->protocol ||
            !st->scheme || st->scheme_len == 0 ||
            !st->path || st->path_len == 0) {
            hpack_headers_free(hdrs, cnt); free(hdrs);
            return H3_ERR_MESSAGE_ERROR;
        }
        if ((h3_streq_ci(st->scheme, st->scheme_len, "http", 4) ||
             h3_streq_ci(st->scheme, st->scheme_len, "https", 5)) &&
            (!st->authority || st->authority_len == 0)) {
            hpack_headers_free(hdrs, cnt); free(hdrs);
            return H3_ERR_MESSAGE_ERROR;
        }
    }
    st->req_headers = hdrs;
    st->req_header_count = cnt;
    st->req_headers_done = 1;
    return 0;
}

static int h3_build_response(H3Conn *h3, H3Stream *st, H3Response *resp,
                             int keep_open) {
    HpackField fields_stack[16];
    char lname_stack[512];
    HpackField *fields;
    Buffer *qsec = &h3->hdr_qsec, *out = &h3->hdr_out;
    char statusbuf[8];
    size_t i, nf = 0;
    uint64_t rc = 0;
    int sn;
    char *lname = NULL;

    qsec->len = 0;
    out->len = 0;
    sn = snprintf(statusbuf, sizeof(statusbuf), "%d", resp->status);
    if (resp->header_count + 1 <= sizeof(fields_stack) / sizeof(fields_stack[0]))
        fields = fields_stack;
    else {
        fields = calloc(resp->header_count + 1, sizeof(*fields));
        if (!fields) return H3_ERR_INTERNAL_ERROR;
    }
    fields[nf].name = ":status";
    fields[nf].name_len = 7;
    fields[nf].value = statusbuf;
    fields[nf].value_len = (size_t)sn;
    fields[nf].no_index = 0;
    nf++;
    {
        size_t total = 0, loff = 0, k;
        for (i = 0; i < resp->header_count; i++) {
            HHeader *h = &resp->headers[i];
            if (h->name_len == 0 || h->name[0] == ':') continue;
            if (h3_connection_header(h->name, h->name_len)) continue;
            total += h->name_len;
        }
        if (total <= sizeof(lname_stack)) lname = lname_stack;
        else {
            lname = malloc(total ? total : 1);
            if (!lname) { rc = H3_ERR_INTERNAL_ERROR; goto done; }
        }
        for (i = 0; i < resp->header_count; i++) {
            HHeader *h = &resp->headers[i];
            if (h->name_len == 0 || h->name[0] == ':') continue;
            if (h3_connection_header(h->name, h->name_len)) continue;
            for (k = 0; k < h->name_len; k++) {
                unsigned char ch = (unsigned char)h->name[k];
                lname[loff + k] = (char)((ch >= 'A' && ch <= 'Z')
                                             ? ch + 32 : ch);
            }
            fields[nf].name = lname + loff;
            fields[nf].name_len = h->name_len;
            fields[nf].value = h->value ? h->value : "";
            fields[nf].value_len = h->value ? h->value_len : 0;
            fields[nf].no_index = 0;
            loff += h->name_len;
            nf++;
        }
    }
    if (qpack_encode_section_stream(&h3->qenc, st->id, qsec, fields, nf,
                                    1) != 0) {
        rc = H3_ERR_INTERNAL_ERROR;
        goto done;
    }
    h3_flush_encoder_stream(h3);
    if (h3_frame_encode(out, H3_FRAME_HEADERS, (const uint8_t *)qsec->data,
                        qsec->len) != 0) {
        rc = H3_ERR_INTERNAL_ERROR;
        goto done;
    }
    if (!keep_open && resp->body_fd >= 0) {
        /* Stream the file body over multiple pump calls; send headers now. */
        rc = (uint64_t)h3_send(h3, st->id, (const uint8_t *)out->data,
                                out->len, 0);
        if (rc == 0) {
            st->resp_started = 1;
            h3_body_fd_set(h3, st, resp->body_fd);
            resp->body_fd = -1;
            st->resp_body_off = resp->body_fd_off;
            st->resp_body_len = resp->body_fd_len;
        }
        goto done;
    }
    if (!keep_open && resp->body_len) {
        size_t off = 0;
        while (off < resp->body_len) {
            size_t chunk = resp->body_len - off;
            if (chunk > 16384) chunk = 16384;
            if (h3_frame_encode(out, H3_FRAME_DATA, resp->body + off,
                                chunk) != 0) {
                rc = H3_ERR_INTERNAL_ERROR;
                goto done;
            }
            off += chunk;
        }
    }
    rc = h3_send(h3, st->id, (const uint8_t *)out->data, out->len,
                 keep_open ? 0 : 1);
    if (rc == 0) st->resp_started = 1;
done:
    if (lname && lname != lname_stack) free(lname);
    if (fields != fields_stack) free(fields);
    return (int)rc;
}

static void h3_free_response(H3Response *resp) {
    if (resp->headers) {
        hpack_headers_free(resp->headers, resp->header_count);
        free(resp->headers);
    }
    if (resp->body_fd >= 0) close(resp->body_fd);
    free(resp->body);
    memset(resp, 0, sizeof(*resp));
    resp->body_fd = -1;
}

static void h3_stream_release_request(H3Stream *st) {
    if (!st) return;
    if (st->req_headers) {
        hpack_headers_free(st->req_headers, st->req_header_count);
        free(st->req_headers);
        st->req_headers = NULL;
    }
    st->req_header_count = 0;
    if (st->req_trailers) {
        hpack_headers_free(st->req_trailers, st->req_trailer_count);
        free(st->req_trailers);
        st->req_trailers = NULL;
    }
    st->req_trailer_count = 0;
    buffer_free(&st->req_body);
}

/* Returns 0 when *resp holds a complete response, 1 for H3_SERVE_DEFERRED. */
static int h3_invoke_serve(H3Conn *h3, H3Stream *st, H3Response *resp) {
    H3Request req;
    int r;
    memset(resp, 0, sizeof(*resp));
    resp->body_fd = -1;
    memset(&req, 0, sizeof(req));
    req.headers = st->req_headers;
    req.header_count = st->req_header_count;
    req.method = st->method; req.method_len = st->method_len;
    req.scheme = st->scheme; req.scheme_len = st->scheme_len;
    req.authority = st->authority; req.authority_len = st->authority_len;
    req.path = st->path; req.path_len = st->path_len;
    req.protocol = st->protocol; req.protocol_len = st->protocol_len;
    req.is_connect = st->is_connect;
    req.trailers = st->req_trailers;
    req.trailer_count = st->req_trailer_count;
    req.body = (const uint8_t *)st->req_body.data;
    req.body_len = st->req_body.len;
    req.stream_id = st->id;
    r = h3->cb.serve ? h3->cb.serve(h3->cb.arg, &req, resp) : -1;
    if (r == H3_SERVE_DEFERRED) {
        memset(resp, 0, sizeof(*resp));
        resp->body_fd = -1;
        st->req_deferred = 1;
        return 1;
    }
    if (r != 0 || resp->status < 100 || resp->status > 999) {
        h3_free_response(resp);
        resp->status = 500;
        resp->body = malloc(22);
        if (resp->body) {
            memcpy(resp->body, "Internal Server Error", 21);
            resp->body_len = 21;
        }
    }
    return 0;
}

static uint64_t h3_start_connect(H3Conn *h3, H3Stream *st) {
    H3Response resp;
    uint64_t rc;
    int keep_open;
    if (st->req_served) return 0;
    if (st->is_wt_connect) {
        if (!h3->local.h3_datagram || !h3->local.enable_connect_protocol ||
            !h3->local.enable_webtransport)
            return H3_ERR_MESSAGE_ERROR;
        if (!h3->peer_settings_received) {
            st->wt_wait_settings = 1;
            return 0;
        }
        if (h3->peer.h3_datagram != 1)
            return H3_ERR_MESSAGE_ERROR;
    }
    if (h3_invoke_serve(h3, st, &resp)) {
        /* Deferred (asynchronous) response: the callback now owns the
         * request data copy; release the cached request state. */
        h3_stream_release_request(st);
        st->req_served = 1;
        return 0;
    }
    keep_open = st->is_connect && resp.status >= 200 && resp.status < 300;
    if (keep_open && st->is_wt_connect) {
        if (h3_wt_register_session(h3, st->id) != 0) {
            h3_free_response(&resp);
            resp.status = 500;
            resp.body = malloc(22);
            if (resp.body) {
                memcpy(resp.body, "Internal Server Error", 21);
                resp.body_len = 21;
            }
            keep_open = 0;
        } else {
            st->wt_active = 1;
            st->wt_session = st->id;
        }
    }
    if (keep_open) {
        free(resp.body);
        resp.body = NULL;
        resp.body_len = 0;
    }
    rc = (uint64_t)h3_build_response(h3, st, &resp, keep_open);
    h3_free_response(&resp);
    if (rc) return rc;
    h3_stream_release_request(st);
    st->req_served = 1;
    return 0;
}

static uint64_t h3_finalize_request(H3Conn *h3, H3Stream *st) {
    H3Response resp;
    uint64_t rc;
    if (st->req_served) return 0;
    if (!st->req_headers_done) return H3_ERR_REQUEST_INCOMPLETE;
    if (st->has_content_length && st->content_length != st->req_body.len)
        return H3_ERR_MESSAGE_ERROR;
    if (h3_invoke_serve(h3, st, &resp)) {
        h3_stream_release_request(st);
        st->req_served = 1;
        return 0;
    }
    rc = (uint64_t)h3_build_response(h3, st, &resp, 0);
    h3_free_response(&resp);
    if (rc) return rc;
    h3_stream_release_request(st);
    st->req_served = 1;
    return 0;
}

static uint64_t h3_pump_stream_body(H3Conn *h3, H3Stream *st, size_t budget) {
    unsigned char buf[16384];
    if (!st || st->resp_body_fd < 0) return 0;
    while (st->resp_body_len > 0 && budget > 0) {
        size_t want = st->resp_body_len < sizeof(buf)
                           ? (size_t)st->resp_body_len : sizeof(buf);
        ssize_t n;
        uint64_t rc;
        if (want > budget) want = budget;
        n = pread(st->resp_body_fd, buf, want, (off_t)st->resp_body_off);
        if (n > 0) {
            uint8_t fh[16];
            int hn = h3_varint_encode(fh, sizeof(fh), H3_FRAME_DATA);
            int ln = hn > 0 ? h3_varint_encode(fh + hn,
                                               sizeof(fh) - (size_t)hn,
                                               (uint64_t)n) : -1;
            if (hn <= 0 || ln <= 0) {
                close(st->resp_body_fd);
                h3_body_fd_set(h3, st, -1);
                return H3_ERR_INTERNAL_ERROR;
            }
            rc = (uint64_t)h3_send(h3, st->id, fh, (size_t)(hn + ln), 0);
            if (!rc)
                rc = (uint64_t)h3_send(h3, st->id, buf, (size_t)n, 0);
            if (rc) return rc;
            st->resp_body_off += (uint64_t)n;
            st->resp_body_len -= (uint64_t)n;
            budget -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            close(st->resp_body_fd);
            h3_body_fd_set(h3, st, -1);
            return H3_ERR_INTERNAL_ERROR;
        }
    }
    if (st->resp_body_len == 0) {
        uint64_t rc;
        close(st->resp_body_fd);
        h3_body_fd_set(h3, st, -1);
        rc = (uint64_t)h3_send(h3, st->id, NULL, 0, 1);
        if (rc) return rc;
        st->finished = 1;
    }
    return 0;
}

int h3_conn_pump(H3Conn *h3, size_t max_bytes) {
    uint64_t mask;
    int pending = 0;
    if (!h3) return 0;
    if (h3->error) return -1;
    mask = h3->body_mask;
    while (mask) {
        unsigned i = (unsigned)__builtin_ctzll(mask);
        H3Stream *st;
        uint64_t rc;
        mask &= mask - 1;
        st = &h3->streams[i];
        if (!st->in_use || st->resp_body_fd < 0) continue;
        rc = h3_pump_stream_body(h3, st, max_bytes);
        if (rc) return -1;
        if (st->resp_body_fd >= 0) pending = 1;
    }
    return pending;
}

int h3_conn_has_pending(const H3Conn *h3) {
    return h3 && h3->body_mask != 0;
}

/* Parse Capsule Protocol bytes on an accepted WebTransport CONNECT stream. */
static uint64_t h3_feed_capsules(H3Conn *h3, H3Stream *st,
                                 const uint8_t *data, size_t len) {
    size_t pos = 0;
    if (len) {
        if (st->capsule_buf.len > 65536 - len)
            return H3_ERR_EXCESSIVE_LOAD;
        if (buffer_append(&st->capsule_buf, data, len) != 0)
            return H3_ERR_INTERNAL_ERROR;
    }
    while (pos < st->capsule_buf.len) {
        const uint8_t *buf = (const uint8_t *)st->capsule_buf.data;
        uint64_t type = 0, clen = 0;
        size_t ct = 0, cl = 0;
        const uint8_t *val;
        int r;
        r = h3_varint_decode(buf + pos, st->capsule_buf.len - pos, &type, &ct);
        if (r == 1) break;
        if (r < 0) return H3_ERR_MESSAGE_ERROR;
        r = h3_varint_decode(buf + pos + ct, st->capsule_buf.len - pos - ct,
                             &clen, &cl);
        if (r == 1) break;
        if (r < 0) return H3_ERR_MESSAGE_ERROR;
        if (clen > 65536) return H3_ERR_MESSAGE_ERROR;
        if (st->capsule_buf.len - pos - ct - cl < (size_t)clen) break;
        val = buf + pos + ct + cl;
        if (type == H3_WT_CLOSE_SESSION) {
            if (clen < 4 || clen - 4 > 1024) return H3_ERR_MESSAGE_ERROR;
            h3_wt_deactivate_session(h3, st->wt_session);
            st->wt_active = 0;
            st->wt_close_recv = 1;
            {
                uint64_t rc = h3_send(h3, st->id, NULL, 0, 1);
                if (rc) return rc;
            }
        } else if (type == H3_WT_DRAIN_SESSION) {
            if (clen != 0) return H3_ERR_MESSAGE_ERROR;
        } else if (type == H3_WT_MAX_STREAMS_BIDI ||
                   type == H3_WT_MAX_STREAMS_UNI ||
                   type == H3_WT_MAX_DATA ||
                   type == H3_WT_DATA_BLOCKED ||
                   type == H3_WT_STREAMS_BLOCKED_BIDI ||
                   type == H3_WT_STREAMS_BLOCKED_UNI) {
            uint64_t v = 0;
            size_t vc = 0;
            H3WtSession *ws;
            if (clen == 0 ||
                h3_varint_decode(val, (size_t)clen, &v, &vc) != 0 ||
                vc != (size_t)clen)
                return H3_ERR_MESSAGE_ERROR;
            ws = h3_wt_session_ptr(h3, st->wt_session);
            if (!ws || !ws->active) return H3_ERR_MESSAGE_ERROR;
            if (type == H3_WT_MAX_DATA) {
                if (v < ws->tx_max_data)
                    return H3_ERR_WT_FLOW_CONTROL_ERROR;
                ws->tx_max_data = v;
            } else if (type == H3_WT_MAX_STREAMS_BIDI) {
                if (v < ws->tx_max_bidi)
                    return H3_ERR_WT_FLOW_CONTROL_ERROR;
                ws->tx_max_bidi = v;
            } else if (type == H3_WT_MAX_STREAMS_UNI) {
                if (v < ws->tx_max_uni)
                    return H3_ERR_WT_FLOW_CONTROL_ERROR;
                ws->tx_max_uni = v;
            }
            /* *BLOCKED capsules are validated above and informational only. */
        } else if (type == 0x00) {
            /* DATAGRAM capsule: payload is the associated HTTP Datagram. */
            if (st->wt_active && h3->cb.wt_datagram)
                h3->cb.wt_datagram(h3->cb.arg, st->wt_session, val,
                                   (size_t)clen);
        }
        pos += ct + cl + (size_t)clen;
    }
    if (pos) {
        size_t left = st->capsule_buf.len - pos;
        if (left)
            memmove(st->capsule_buf.data, st->capsule_buf.data + pos, left);
        st->capsule_buf.len = left;
    }
    if (st->wt_close_recv && st->capsule_buf.len > 0)
        return H3_ERR_MESSAGE_ERROR;
    return 0;
}

static uint64_t h3_process_wt_stream(H3Conn *h3, H3Stream *st) {
    if (st->kind == H3_KIND_IGNORE) {
        h3_stream_consume(st, st->in.len);
        if (st->has_fin && st->ooo_count == 0 &&
            st->in_off + st->in.len == st->fin_size)
            st->finished = 1;
        return 0;
    }
    if (!st->wt_sig_done) {
        uint64_t sid = 0;
        size_t ct = 0;
        int r;
        if (st->in.len == 0) return 0;
        r = h3_varint_decode((const uint8_t *)st->in.data, st->in.len,
                             &sid, &ct);
        if (r == 1) return 0;
        if (r < 0) return H3_ERR_FRAME_ERROR;
        h3_stream_consume(st, ct);
        st->wt_sig_done = 1;
        st->wt_session = sid;
        if (sid & 3u) return H3_ERR_ID_ERROR;
        st->wt_session_active = h3_wt_session_active(h3, sid) ? 1 : 0;
        if (!st->wt_session_active) st->kind = H3_KIND_IGNORE;
        if (st->wt_session_active && !st->wt_accounted) {
            H3WtSession *ws = h3_wt_session_ptr(h3, sid);
            st->wt_accounted = 1;
            if (!ws) return H3_ERR_ID_ERROR;
            if (st->is_uni) {
                if (ws->rx_uni >= ws->rx_max_uni)
                    return H3_ERR_WT_FLOW_CONTROL_ERROR;
                ws->rx_uni++;
            } else {
                if (ws->rx_bidi >= ws->rx_max_bidi)
                    return H3_ERR_WT_FLOW_CONTROL_ERROR;
                ws->rx_bidi++;
            }
        }
    }
    if (st->kind == H3_KIND_IGNORE) {
        h3_stream_consume(st, st->in.len);
        if (st->has_fin && st->ooo_count == 0 &&
            st->in_off + st->in.len == st->fin_size)
            st->finished = 1;
        return 0;
    }
    if (st->in.len) {
        size_t len = st->in.len;
        H3WtSession *ws = h3_wt_session_ptr(h3, st->wt_session);
        if (!ws || !ws->active) return H3_ERR_WT_SESSION_GONE;
        if (ws->rx_data > ws->rx_max_data ||
            len > ws->rx_max_data - ws->rx_data)
            return H3_ERR_WT_FLOW_CONTROL_ERROR;
        ws->rx_data += len;
        if (h3->cb.wt_stream)
            h3->cb.wt_stream(h3->cb.arg, st->wt_session, st->id,
                             st->is_uni, (const uint8_t *)st->in.data,
                             len, 0);
        h3_stream_consume(st, len);
    }
    if (st->has_fin && st->ooo_count == 0 &&
        st->in_off + st->in.len == st->fin_size && !st->wt_fin_notified) {
        if (h3->cb.wt_stream && st->wt_session_active)
            h3->cb.wt_stream(h3->cb.arg, st->wt_session, st->id,
                             st->is_uni, NULL, 0, 1);
        st->wt_fin_notified = 1;
        if (!st->outgoing) st->finished = 1;
    }
    return 0;
}

static uint64_t h3_process_request(H3Conn *h3, H3Stream *st) {
    if (st->kind == H3_KIND_IGNORE) {
        h3_stream_consume(st, st->in.len);
        return 0;
    }
    if (st->kind == H3_KIND_WT_BIDI)
        return h3_process_wt_stream(h3, st);
    /* After GOAWAY, streams above the advertised last stream ID must not be
     * processed as new requests (RFC 9114 §5.2). */
    if (h3->goaway_sent && !st->is_uni && st->id > h3->goaway_last_id) {
        if (st->in.len) h3_stream_consume(st, st->in.len);
        st->req_served = 1;
        return 0;
    }
    /* Client-initiated bidi streams that begin with the WT_STREAM signal
     * (0x41) carry a WebTransport session ID and raw payload; all others are
     * HTTP/3 request streams. */
    if (!st->kind_done) {
        uint64_t sig = 0;
        size_t ct = 0;
        int r;
        if (st->in.len == 0) return 0;
        r = h3_varint_decode((const uint8_t *)st->in.data, st->in.len,
                             &sig, &ct);
        if (r == 1) return 0;
        if (r < 0) return H3_ERR_FRAME_ERROR;
        if (sig == H3_WT_STREAM_SIGNAL) {
            h3_stream_consume(st, ct);
            st->kind = H3_KIND_WT_BIDI;
            st->kind_done = 1;
            return h3_process_wt_stream(h3, st);
        }
        st->kind_done = 1;
    }
    if (st->wt_wait_settings) {
        uint64_t rc;
        if (!h3->peer_settings_received) return 0;
        st->wt_wait_settings = 0;
        rc = h3_start_connect(h3, st);
        if (rc) return rc;
    }
    while (st->in.len > 0) {
        H3Frame f;
        size_t consumed = 0;
        int r = h3_frame_decode((const uint8_t *)st->in.data, st->in.len,
                                &f, &consumed);
        if (r == 1) break;
        if (r < 0) return H3_ERR_FRAME_ERROR;
        switch (f.type) {
        case H3_FRAME_DATA:
            if (!st->req_headers_done)
                return H3_ERR_FRAME_UNEXPECTED;
            if (st->is_connect) {
                if (st->wt_close_recv) return H3_ERR_MESSAGE_ERROR;
                if (st->is_wt_connect && st->wt_active) {
                    uint64_t rc = h3_feed_capsules(h3, st, f.payload,
                                                   f.payload_len);
                    if (rc) return rc;
                } else if (!st->is_wt_connect && h3->cb.connect_data &&
                           f.payload_len) {
                    h3->cb.connect_data(h3->cb.arg, st->id, f.payload,
                                        f.payload_len, 0);
                }
                break;
            }
            if (st->req_trailers_done)
                return H3_ERR_FRAME_UNEXPECTED;
            if (st->req_body.len > H3_REQ_BODY_MAX - f.payload_len)
                return H3_ERR_EXCESSIVE_LOAD;
            if (f.payload_len &&
                buffer_append(&st->req_body, f.payload, f.payload_len) != 0)
                return H3_ERR_INTERNAL_ERROR;
            break;
        case H3_FRAME_HEADERS:
            if (!st->req_headers_done) {
                uint64_t rc = h3_decode_request_headers(h3, st, f.payload,
                                                        f.payload_len);
                if (rc) return rc;
                if (st->id > h3->max_req_stream_id)
                    h3->max_req_stream_id = st->id;
                if (st->is_connect) {
                    if (st->is_wt_connect && !h3->peer_settings_received) {
                        st->wt_wait_settings = 1;
                    } else {
                        rc = h3_start_connect(h3, st);
                        if (rc) return rc;
                    }
                }
            } else if (st->is_connect) {
                return H3_ERR_FRAME_UNEXPECTED;
            } else if (!st->req_trailers_done) {
                HHeader *tr = calloc(H3_MAX_HEADERS, sizeof(*tr));
                size_t cnt = 0;
                uint64_t reqic = 0;
                if (!tr) return H3_ERR_INTERNAL_ERROR;
                r = qpack_decoder_decode_section(&h3->qdec, f.payload,
                                                 f.payload_len, tr,
                                                 H3_MAX_HEADERS, &cnt,
                                                 H3_FIELD_SECTION_MAX, &reqic);
                if (r != 0 || h3_validate_trailers(tr, cnt) != 0) {
                    if (cnt) hpack_headers_free(tr, cnt);
                    free(tr);
                    return r != 0 ? H3_ERR_QPACK_DECOMPRESSION_FAILED
                                  : H3_ERR_MESSAGE_ERROR;
                }
                if (reqic > 0 && h3->started && h3->qdec_id) {
                    Buffer ack = {0};
                    if (qpack_encode_section_ack(&ack, st->id) == 0) {
                        uint64_t arc = h3_send(h3, h3->qdec_id,
                                               (const uint8_t *)ack.data,
                                               ack.len, 0);
                        buffer_free(&ack);
                        if (arc) {
                            hpack_headers_free(tr, cnt);
                            free(tr);
                            return arc;
                        }
                    } else {
                        buffer_free(&ack);
                    }
                }
                if (st->req_trailers) {
                    hpack_headers_free(st->req_trailers,
                                       st->req_trailer_count);
                    free(st->req_trailers);
                }
                st->req_trailers = tr;
                st->req_trailer_count = cnt;
                st->req_trailers_done = 1;
            } else {
                return H3_ERR_FRAME_UNEXPECTED;
            }
            break;
        case H3_FRAME_PUSH_PROMISE:
        case H3_FRAME_CANCEL_PUSH:
        case H3_FRAME_SETTINGS:
        case H3_FRAME_GOAWAY:
        case H3_FRAME_MAX_PUSH_ID:
        case 0x02: case 0x06: case 0x08: case 0x09:
            return H3_ERR_FRAME_UNEXPECTED;
        default:
            /* Unknown and reserved extension frames are ignored. */
            break;
        }
        h3_stream_consume(st, consumed);
        if (st->wt_wait_settings) break;
    }
    return 0;
}

/* ---------- control / unidirectional streams ---------- */

static uint64_t h3_process_control(H3Conn *h3, H3Stream *st) {
    while (st->in.len > 0) {
        H3Frame f;
        size_t consumed = 0;
        int r = h3_frame_decode((const uint8_t *)st->in.data, st->in.len,
                                &f, &consumed);
        if (r == 1) break;
        if (r < 0) return H3_ERR_FRAME_ERROR;
        if (!st->got_settings && f.type != H3_FRAME_SETTINGS)
            return H3_ERR_MISSING_SETTINGS;
        switch (f.type) {
        case H3_FRAME_SETTINGS:
            if (st->got_settings) return H3_ERR_FRAME_UNEXPECTED;
            {
                uint64_t rc = h3_settings_parse(f.payload, f.payload_len,
                                                &h3->peer);
                if (rc) return rc;
                h3->peer_settings_received = 1;
                st->got_settings = 1;
                if (qpack_encoder_set_peer_settings(
                        &h3->qenc, h3->peer.qpack_max_table_capacity,
                        h3->peer.qpack_blocked_streams) != 0)
                    return H3_ERR_INTERNAL_ERROR;
                h3_flush_encoder_stream(h3);
                {
                    size_t si;
                    for (si = 0; si < H3_MAX_STREAMS; si++) {
                        H3Stream *ws = &h3->streams[si];
                        if (ws->in_use && ws->wt_wait_settings) {
                            uint64_t wrc = h3_process_request(h3, ws);
                            if (wrc) return wrc;
                        }
                    }
                }
            }
            break;
        case H3_FRAME_CANCEL_PUSH:
            {
                uint64_t id = 0;
                size_t ct = 0;
                if (h3_varint_decode(f.payload, f.payload_len, &id, &ct) != 0 ||
                    ct != f.payload_len)
                    return H3_ERR_FRAME_ERROR;
                /* Server never promises pushes, so no push ID was promised. */
                (void)id;
                return H3_ERR_ID_ERROR;
            }
        case H3_FRAME_GOAWAY:
            {
                uint64_t id = 0;
                size_t ct = 0;
                if (h3_varint_decode(f.payload, f.payload_len, &id, &ct) != 0 ||
                    ct != f.payload_len)
                    return H3_ERR_FRAME_ERROR;
                if (h3->peer_goaway && id > h3->peer_goaway_last_id)
                    return H3_ERR_ID_ERROR;
                h3->peer_goaway = 1;
                h3->peer_goaway_last_id = id;
            }
            break;
        case H3_FRAME_MAX_PUSH_ID:
            {
                uint64_t id = 0;
                size_t ct = 0;
                if (h3_varint_decode(f.payload, f.payload_len, &id, &ct) != 0 ||
                    ct != f.payload_len)
                    return H3_ERR_FRAME_ERROR;
                if (h3->has_max_push_id && id < h3->max_push_id)
                    return H3_ERR_ID_ERROR;
                h3->has_max_push_id = 1;
                h3->max_push_id = id;
            }
            break;
        case H3_FRAME_DATA:
        case H3_FRAME_HEADERS:
        case H3_FRAME_PUSH_PROMISE:
        case 0x02: case 0x06: case 0x08: case 0x09:
            return H3_ERR_FRAME_UNEXPECTED;
        default:
            break; /* unknown / reserved extension frames ignored */
        }
        h3_stream_consume(st, consumed);
    }
    return 0;
}

static uint64_t h3_process_uni(H3Conn *h3, H3Stream *st) {
    if (!st->kind_done) {
        uint64_t type = 0;
        size_t ct = 0;
        int r;
        if (st->in.len == 0) return 0;
        r = h3_varint_decode((const uint8_t *)st->in.data, st->in.len,
                             &type, &ct);
        if (r == 1) {
            if (st->has_fin && st->ooo_count == 0 &&
                st->in_off + st->in.len == st->fin_size) {
                /* Closed before the stream type: tolerate (RFC 9114 §6.2). */
                st->kind = H3_KIND_IGNORE;
                st->kind_done = 1;
                st->finished = 1;
                h3_stream_consume(st, st->in.len);
            }
            return 0;
        }
        if (r < 0) return H3_ERR_FRAME_ERROR;
        h3_stream_consume(st, ct);
        st->kind_done = 1;
        if (type == H3_STREAM_CONTROL) {
            if (h3->seen_client_control) return H3_ERR_STREAM_CREATION_ERROR;
            h3->seen_client_control = 1;
            st->kind = H3_KIND_CONTROL;
        } else if (type == H3_STREAM_PUSH) {
            return H3_ERR_STREAM_CREATION_ERROR;
        } else if (type == H3_STREAM_QPACK_ENCODER) {
            if (h3->seen_client_qenc) return H3_ERR_STREAM_CREATION_ERROR;
            h3->seen_client_qenc = 1;
            st->kind = H3_KIND_QPACK_ENC;
        } else if (type == H3_STREAM_QPACK_DECODER) {
            if (h3->seen_client_qdec) return H3_ERR_STREAM_CREATION_ERROR;
            h3->seen_client_qdec = 1;
            st->kind = H3_KIND_QPACK_DEC;
        } else if (type == H3_STREAM_WEBTRANSPORT) {
            st->kind = H3_KIND_WT_UNI;
        } else {
            st->kind = H3_KIND_IGNORE;
        }
    }
    if (st->kind == H3_KIND_CONTROL)
        return h3_process_control(h3, st);
    if (st->kind == H3_KIND_QPACK_ENC) {
        if (st->in.len) {
            if (qpack_decoder_feed_encoder(&h3->qdec,
                                           (const uint8_t *)st->in.data,
                                           st->in.len) != 0)
                return H3_ERR_QPACK_ENCODER_STREAM_ERROR;
            h3_stream_consume(st, st->in.len);
        }
        return 0;
    }
    if (st->kind == H3_KIND_QPACK_DEC) {
        if (st->in.len) {
            if (qpack_encoder_feed_decoder(&h3->qenc,
                                           (const uint8_t *)st->in.data,
                                           st->in.len) != 0)
                return H3_ERR_QPACK_DECODER_STREAM_ERROR;
            h3_stream_consume(st, st->in.len);
        }
        return 0;
    }
    if (st->kind == H3_KIND_WT_UNI)
        return h3_process_wt_stream(h3, st);
    /* Ignored/reserved streams: discard all received data. */
    if (st->in.len) h3_stream_consume(st, st->in.len);
    return 0;
}

uint64_t h3_conn_on_stream(H3Conn *h3, uint64_t stream_id, uint64_t offset,
                           const uint8_t *data, size_t len, int fin) {
    H3Stream *st;
    int is_uni;
    uint64_t rc;
    if (!h3) return H3_ERR_INTERNAL_ERROR;
    if (h3->error) return h3->error;
    if (!data && len) return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (offset > UINT64_MAX - len)
        return h3_fail(h3, H3_ERR_GENERAL_PROTOCOL_ERROR);
    /* Server-initiated stream IDs (odd) must never arrive from the peer,
     * except client responses on a locally opened bidirectional WT stream. */
    if (stream_id & 1) {
        H3Stream *ex = h3_find_stream(h3, stream_id);
        if (!ex || ex->is_uni || !ex->outgoing)
            return h3_fail(h3, H3_ERR_STREAM_CREATION_ERROR);
    }
    is_uni = (stream_id & 2) != 0;
    st = h3_get_stream(h3, stream_id, is_uni);
    if (!st) return h3_fail(h3, H3_ERR_EXCESSIVE_LOAD);
    if (st->is_uni != is_uni) return h3_fail(h3, H3_ERR_STREAM_CREATION_ERROR);

    if (fin) {
        uint64_t fend = offset + len;
        if (offset > UINT64_MAX - len)
            return h3_fail(h3, H3_ERR_GENERAL_PROTOCOL_ERROR);
        if (st->has_fin) {
            if (st->fin_size != fend)
                return h3_fail(h3, H3_ERR_GENERAL_PROTOCOL_ERROR);
        } else {
            st->has_fin = 1;
            st->fin_size = fend;
        }
    } else if (st->has_fin && offset + len > st->fin_size) {
        return h3_fail(h3, H3_ERR_GENERAL_PROTOCOL_ERROR);
    }
    if ((int)st->finished) return 0;

    rc = h3_stream_add_data(h3, st, offset, data, len);
    if (rc) return h3_fail(h3, rc);

    for (;;) {
        size_t before = st->in.len;
        uint64_t before_off = st->in_off;
        if (st->is_uni) {
            rc = h3_process_uni(h3, st);
        } else {
            rc = h3_process_request(h3, st);
        }
        if (rc) return h3_fail(h3, rc);
        if (st->in.len == before && st->in_off == before_off) break;
    }

    /* Truncated trailing frame/bytes on a stream that reached FIN. */
    if (st->has_fin && st->ooo_count == 0 &&
        st->in_off + st->in.len == st->fin_size) {
        if (st->kind == H3_KIND_WT_BIDI || st->kind == H3_KIND_WT_UNI) {
            if (st->in.len > 0) return h3_fail(h3, H3_ERR_FRAME_ERROR);
            if (st->wt_sig_done && st->wt_session_active &&
                !st->wt_fin_notified && h3->cb.wt_stream) {
                h3->cb.wt_stream(h3->cb.arg, st->wt_session, st->id,
                                 st->is_uni, NULL, 0, 1);
                st->wt_fin_notified = 1;
            }
            st->finished = 1;
            return 0;
        }
        if (!st->is_uni && st->is_connect) {
            if (st->in.len > 0)
                return h3_fail(h3, H3_ERR_FRAME_ERROR);
            if (st->capsule_buf.len > 0)
                return h3_fail(h3, H3_ERR_MESSAGE_ERROR);
            if (st->wt_active) {
                h3_wt_deactivate_session(h3, st->wt_session);
                st->wt_active = 0;
                st->finished = 1;
            } else if (!st->is_wt_connect && h3->cb.connect_data) {
                /* The application tunnel owns closing its response side and
                 * finishes the stream via h3_conn_send_data(..., fin=1). */
                h3->cb.connect_data(h3->cb.arg, st->id, NULL, 0, 1);
            } else {
                st->finished = 1;
            }
            return 0;
        }
        if (st->kind == H3_KIND_IGNORE) {
            st->finished = 1;
            return 0;
        }
        if (st->is_uni) {
            if (st->kind == H3_KIND_IGNORE ||
                st->kind == H3_KIND_UNI_UNKNOWN) {
                st->finished = 1;
                return 0;
            }
            /* Critical streams (control, QPACK encoder/decoder) stay open. */
            return h3_fail(h3, H3_ERR_CLOSED_CRITICAL_STREAM);
        }
        if (st->in.len > 0)
            return h3_fail(h3, H3_ERR_FRAME_ERROR);
        rc = h3_finalize_request(h3, st);
        if (rc) return h3_fail(h3, rc);
        if (st->resp_body_fd < 0 && !st->req_deferred) st->finished = 1;
    }
    return 0;
}

void h3_conn_on_stream_reset(H3Conn *h3, uint64_t stream_id,
                             uint64_t error_code) {
    H3Stream *st;
    if (!h3 || h3->error) return;
    st = h3_find_stream(h3, stream_id);
    if (!st || !st->in_use || st->is_uni) return;
    if (st->wt_active) {
        h3_wt_deactivate_session(h3, st->wt_session);
        st->wt_active = 0;
    }
    if (st->resp_body_fd >= 0) {
        close(st->resp_body_fd);
        h3_body_fd_set(h3, st, -1);
    }
    h3_stream_release_request(st);
    st->finished = 1;
    if (h3->cb.stream_reset)
        h3->cb.stream_reset(h3->cb.arg, stream_id, error_code);
}

uint64_t h3_conn_error(const H3Conn *h3) {
    return h3 ? h3->error : H3_ERR_INTERNAL_ERROR;
}

int h3_conn_peer_settings_received(const H3Conn *h3) {
    return h3 ? h3->peer_settings_received : 0;
}

const H3Settings *h3_conn_peer_settings(const H3Conn *h3) {
    return h3 ? &h3->peer : NULL;
}

const H3Settings *h3_conn_local_settings(const H3Conn *h3) {
    return h3 ? &h3->local : NULL;
}

uint64_t h3_conn_send_goaway(H3Conn *h3, uint64_t last_stream_id) {
    Buffer out = {0}, payload = {0};
    uint8_t idbuf[16];
    int n;
    uint64_t rc;
    if (!h3) return H3_ERR_INTERNAL_ERROR;
    if (h3->error) return h3->error;
    if (!h3->started || !h3->ctrl_id)
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (h3->goaway_sent) return 0;
    /* Client-initiated bidirectional stream IDs are divisible by 4. */
    last_stream_id &= ~3ull;
    n = h3_varint_encode(idbuf, sizeof(idbuf), last_stream_id);
    if (n <= 0) return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (buffer_append(&payload, idbuf, (size_t)n) != 0 ||
        h3_frame_encode(&out, H3_FRAME_GOAWAY,
                        (const uint8_t *)payload.data, payload.len) != 0) {
        buffer_free(&payload);
        buffer_free(&out);
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    }
    buffer_free(&payload);
    rc = h3_send(h3, h3->ctrl_id, (const uint8_t *)out.data, out.len, 0);
    buffer_free(&out);
    if (rc) return rc;
    h3->goaway_sent = 1;
    h3->goaway_last_id = last_stream_id;
    return 0;
}

int h3_conn_goaway_sent(const H3Conn *h3) {
    return h3 ? h3->goaway_sent : 0;
}

uint64_t h3_conn_goaway_last_stream(const H3Conn *h3) {
    return h3 ? h3->goaway_last_id : 0;
}

uint64_t h3_conn_last_request_stream(const H3Conn *h3) {
    return h3 ? h3->max_req_stream_id : 0;
}

int h3_conn_peer_goaway(const H3Conn *h3) {
    return h3 ? h3->peer_goaway : 0;
}

size_t h3_conn_active_requests(const H3Conn *h3) {
    size_t i, n = 0;
    if (!h3) return 0;
    for (i = 0; i < H3_MAX_STREAMS; i++) {
        const H3Stream *st = &h3->streams[i];
        if (st->in_use && !st->is_uni && !st->finished) n++;
    }
    return n;
}

uint64_t h3_conn_control_stream_id(const H3Conn *h3) {
    return h3 ? h3->ctrl_id : 0;
}

uint64_t h3_conn_qpack_encoder_stream_id(const H3Conn *h3) {
    return h3 ? h3->qenc_id : 0;
}

uint64_t h3_conn_qpack_decoder_stream_id(const H3Conn *h3) {
    return h3 ? h3->qdec_id : 0;
}
uint64_t h3_conn_on_datagram(H3Conn *h3, const uint8_t *data, size_t len) {
    uint64_t qsid = 0, sid;
    size_t ct = 0;
    H3Stream *st;
    if (!h3) return H3_ERR_INTERNAL_ERROR;
    if (h3->error) return h3->error;
    if (!h3->local.h3_datagram || !h3->peer_settings_received ||
        h3->peer.h3_datagram != 1)
        return h3_fail(h3, H3_ERR_DATAGRAM_ERROR);
    if (!data) return h3_fail(h3, H3_ERR_DATAGRAM_ERROR);
    if (h3_varint_decode(data, len, &qsid, &ct) != 0)
        return h3_fail(h3, H3_ERR_DATAGRAM_ERROR);
    if (qsid > (((uint64_t)1 << 60) - 1))
        return h3_fail(h3, H3_ERR_DATAGRAM_ERROR);
    sid = qsid << 2;
    if (h3_wt_session_active(h3, sid)) {
        if (h3->cb.wt_datagram)
            h3->cb.wt_datagram(h3->cb.arg, sid, data + ct, len - ct);
        return 0;
    }
    st = h3_find_stream(h3, sid);
    if (st && st->in_use && !st->is_uni && st->kind == H3_KIND_REQUEST &&
        !st->is_wt_connect)
        return h3_fail(h3, H3_ERR_DATAGRAM_ERROR);
    return 0; /* unknown or closed session: silently drop */
}

int h3_conn_send_raw(H3Conn *h3, uint64_t stream_id,
                     const uint8_t *data, size_t len, int fin) {
    if (!h3 || (!data && len)) return -1;
    return h3_send(h3, stream_id, data, len, fin) == 0 ? 0 : -1;
}

uint64_t h3_conn_wt_open_stream(H3Conn *h3, uint64_t session_id, int is_uni) {
    H3WtSession *ws;
    H3Stream *st;
    uint64_t id;
    uint8_t prefix[24];
    int n = 0, nt, ns;
    if (!h3 || !h3->started || h3->error) return 0;
    ws = h3_wt_session_ptr(h3, session_id);
    if (!ws || !ws->active) return 0;
    if (is_uni) {
        if (ws->tx_uni >= ws->tx_max_uni) return 0;
        id = h3->next_wt_uni_id;
        if (id < 15 || (id & 3u) != 3u) id = 15;
    } else {
        if (ws->tx_bidi >= ws->tx_max_bidi) return 0;
        id = h3->next_wt_bidi_id;
        if ((id & 3u) != 1u) id = 1;
    }
    while (h3_find_stream(h3, id)) id += 4;
    st = h3_get_stream(h3, id, is_uni);
    if (!st) return 0;
    st->kind = is_uni ? H3_KIND_WT_UNI : H3_KIND_WT_BIDI;
    st->wt_session = session_id;
    st->wt_session_active = 1;
    st->wt_sig_done = 1;
    st->wt_accounted = 1;
    st->outgoing = 1;
    nt = h3_varint_encode(prefix, sizeof(prefix),
                          is_uni ? H3_STREAM_WEBTRANSPORT
                                 : H3_WT_STREAM_SIGNAL);
    if (nt <= 0) { st->finished = 1; return 0; }
    n = nt;
    ns = h3_varint_encode(prefix + n, sizeof(prefix) - (size_t)n, session_id);
    if (ns <= 0) { st->finished = 1; return 0; }
    n += ns;
    if (h3_send(h3, id, prefix, (size_t)n, 0) != 0) {
        st->finished = 1;
        return 0;
    }
    if (is_uni) {
        ws->tx_uni++;
        h3->next_wt_uni_id = id + 4;
    } else {
        ws->tx_bidi++;
        h3->next_wt_bidi_id = id + 4;
    }
    return id;
}

int h3_conn_wt_send_stream(H3Conn *h3, uint64_t stream_id,
                           const uint8_t *data, size_t len, int fin) {
    H3Stream *st;
    H3WtSession *ws;
    uint64_t rc;
    if (!h3 || (!data && len) || h3->error) return -1;
    st = h3_find_stream(h3, stream_id);
    if (!st || !st->in_use || st->finished || !st->wt_session_active ||
        (st->kind != H3_KIND_WT_BIDI && st->kind != H3_KIND_WT_UNI))
        return -1;
    if (st->is_uni && !st->outgoing) return -1;
    ws = h3_wt_session_ptr(h3, st->wt_session);
    if (!ws || !ws->active) return -1;
    if (len) {
        if (ws->tx_data > ws->tx_max_data ||
            len > ws->tx_max_data - ws->tx_data)
            return -1;
        ws->tx_data += len;
    }
    rc = h3_send(h3, stream_id, data, len, fin);
    if (rc) {
        if (len) ws->tx_data -= len;
        return -1;
    }
    if (fin) st->finished = 1;
    return 0;
}

int h3_conn_wt_session_limits(const H3Conn *h3, uint64_t session_id,
                              uint64_t *max_data, uint64_t *max_bidi,
                              uint64_t *max_uni, uint64_t *used_data) {
    int i;
    if (!h3) return -1;
    i = h3_wt_find_session(h3, session_id);
    if (i < 0) return -1;
    if (max_data) *max_data = h3->wt_sessions[i].tx_max_data;
    if (max_bidi) *max_bidi = h3->wt_sessions[i].tx_max_bidi;
    if (max_uni) *max_uni = h3->wt_sessions[i].tx_max_uni;
    if (used_data) *used_data = h3->wt_sessions[i].tx_data;
    return h3->wt_sessions[i].active ? 0 : -1;
}

/* ---------- asynchronous / incremental responses ---------- */

static uint64_t h3_encode_and_send_headers(H3Conn *h3, uint64_t stream_id,
                                           int with_status, int status,
                                           const HHeader *headers,
                                           size_t header_count, int fin) {
    HpackField fields[66];
    Buffer qsec = {0}, out = {0};
    char statusbuf[8];
    size_t i, nf = 0;
    int sn = 0;
    uint64_t rc = 0;

    if (with_status) {
        if (status < 100 || status > 999) return H3_ERR_INTERNAL_ERROR;
        sn = snprintf(statusbuf, sizeof(statusbuf), "%d", status);
        if (sn <= 0 || (size_t)sn >= sizeof(statusbuf))
            return H3_ERR_INTERNAL_ERROR;
        fields[nf].name = ":status";
        fields[nf].name_len = 7;
        fields[nf].value = statusbuf;
        fields[nf].value_len = (size_t)sn;
        fields[nf].no_index = 0;
        nf++;
    }
    if (header_count > sizeof(fields) / sizeof(fields[0]) - nf)
        return H3_ERR_EXCESSIVE_LOAD;
    {
        size_t total = 0, loff = 0, k;
        char *lname = NULL;
        for (i = 0; i < header_count; i++) {
            const HHeader *h = &headers[i];
            if (!h->name || h->name_len == 0) return H3_ERR_MESSAGE_ERROR;
            if (with_status) {
                if (h->name[0] == ':') continue;
                if (h3_connection_header(h->name, h->name_len)) continue;
            } else if (h3_validate_trailers(h, 1) != 0) {
                return H3_ERR_MESSAGE_ERROR;
            }
            total += h->name_len;
        }
        lname = malloc(total ? total : 1);
        if (!lname) return H3_ERR_INTERNAL_ERROR;
        for (i = 0; i < header_count; i++) {
            const HHeader *h = &headers[i];
            if (with_status) {
                if (h->name[0] == ':') continue;
                if (h3_connection_header(h->name, h->name_len)) continue;
            }
            for (k = 0; k < h->name_len; k++) {
                unsigned char ch = (unsigned char)h->name[k];
                lname[loff + k] = (char)((ch >= 'A' && ch <= 'Z')
                                             ? ch + 32 : ch);
            }
            fields[nf].name = lname + loff;
            fields[nf].name_len = h->name_len;
            fields[nf].value = h->value ? h->value : "";
            fields[nf].value_len = h->value ? h->value_len : 0;
            fields[nf].no_index = 0;
            loff += h->name_len;
            nf++;
        }
        if (qpack_encode_section_stream(&h3->qenc, stream_id, &qsec, fields,
                                        nf, 1) != 0) {
            free(lname);
            rc = H3_ERR_INTERNAL_ERROR;
            goto done;
        }
        h3_flush_encoder_stream(h3);
        if (h3_frame_encode(&out, H3_FRAME_HEADERS,
                            (const uint8_t *)qsec.data, qsec.len) != 0) {
            free(lname);
            rc = H3_ERR_INTERNAL_ERROR;
            goto done;
        }
        free(lname);
    }
    rc = h3_send(h3, stream_id, (const uint8_t *)out.data, out.len, fin);
done:
    buffer_free(&qsec);
    buffer_free(&out);
    return rc;
}

static H3Stream *h3_api_stream(H3Conn *h3, uint64_t stream_id) {
    H3Stream *st;
    if (!h3) return NULL;
    if (h3->error) return NULL;
    st = h3_find_stream(h3, stream_id);
    if (!st || st->is_uni || !st->in_use || st->finished) return NULL;
    return st;
}

uint64_t h3_conn_respond_headers(H3Conn *h3, uint64_t stream_id, int status,
                                 const HHeader *headers, size_t header_count) {
    H3Stream *st = h3_api_stream(h3, stream_id);
    uint64_t rc;
    if (!st || st->resp_started) return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    rc = h3_encode_and_send_headers(h3, stream_id, 1, status, headers,
                                    header_count, 0);
    if (rc) return rc;
    st->resp_started = 1;
    st->req_deferred = 0;
    return 0;
}

uint64_t h3_conn_respond(H3Conn *h3, uint64_t stream_id, int status,
                         const HHeader *headers, size_t header_count,
                         const uint8_t *body, size_t body_len, int fin) {
    H3Stream *st;
    uint64_t rc;
    if (!h3 || (!body && body_len)) return H3_ERR_INTERNAL_ERROR;
    if (h3->error) return h3->error;
    st = h3_find_stream(h3, stream_id);
    if (!st || st->is_uni || st->finished || st->resp_started)
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    rc = h3_encode_and_send_headers(h3, stream_id, 1, status, headers,
                                    header_count, 0);
    if (rc) return rc;
    st->resp_started = 1;
    st->req_deferred = 0;
    if (fin)
        rc = h3_conn_send_data(h3, stream_id, body, body_len, 1);
    else if (body_len)
        rc = h3_conn_send_data(h3, stream_id, body, body_len, 0);
    return rc;
}

uint64_t h3_conn_send_data(H3Conn *h3, uint64_t stream_id,
                           const uint8_t *data, size_t len, int fin) {
    H3Stream *st = h3_api_stream(h3, stream_id);
    size_t off = 0;
    if (!st || (!data && len)) return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (!st->resp_started || st->resp_trailers_done)
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    if (len == 0) {
        if (!fin) return 0;
        {
            uint64_t rc = h3_send(h3, stream_id, NULL, 0, 1);
            if (rc) return rc;
        }
        st->finished = 1;
        return 0;
    }
    while (off < len) {
        size_t chunk = len - off;
        Buffer out = {0};
        uint64_t rc;
        if (chunk > 16384) chunk = 16384;
        if (h3_frame_encode(&out, H3_FRAME_DATA, data + off, chunk) != 0) {
            buffer_free(&out);
            return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
        }
        rc = h3_send(h3, stream_id, (const uint8_t *)out.data, out.len,
                     (fin && off + chunk >= len) ? 1 : 0);
        buffer_free(&out);
        if (rc) return rc;
        off += chunk;
    }
    if (fin) st->finished = 1;
    return 0;
}

uint64_t h3_conn_send_trailers(H3Conn *h3, uint64_t stream_id,
                               const HHeader *headers, size_t header_count,
                               int fin) {
    H3Stream *st = h3_api_stream(h3, stream_id);
    uint64_t rc;
    if (!st || !st->resp_started || st->resp_trailers_done)
        return h3_fail(h3, H3_ERR_INTERNAL_ERROR);
    rc = h3_encode_and_send_headers(h3, stream_id, 0, 0, headers,
                                    header_count, fin);
    if (rc) return rc;
    st->resp_trailers_done = 1;
    if (fin) st->finished = 1;
    return 0;
}

int h3_conn_wt_send_datagram(H3Conn *h3, uint64_t session_id,
                             const uint8_t *data, size_t len) {
    Buffer out = {0};
    uint8_t hdr[8];
    int n, rc;
    if (!h3 || (!data && len) || (session_id & 3u) != 0) return -1;
    if (!h3->local.h3_datagram || !h3->peer_settings_received ||
        h3->peer.h3_datagram != 1)
        return -1;
    if (!h3_wt_session_active(h3, session_id)) return -1;
    if (!h3->cb.send_datagram) return -1;
    n = h3_varint_encode(hdr, sizeof(hdr), session_id >> 2);
    if (n < 0) return -1;
    if (buffer_append(&out, hdr, (size_t)n) != 0 ||
        (len && buffer_append(&out, data, len) != 0)) {
        buffer_free(&out);
        return -1;
    }
    rc = h3->cb.send_datagram(h3->cb.arg, (const uint8_t *)out.data, out.len);
    buffer_free(&out);
    return rc == 0 ? 0 : -1;
}

int h3_conn_wt_send_capsule(H3Conn *h3, uint64_t session_id,
                            uint64_t capsule_type,
                            const uint8_t *payload, size_t len,
                            int fin) {
    Buffer cap = {0}, frame = {0};
    uint8_t hdr[16];
    int n, rc;
    if (!h3 || (!payload && len)) return -1;
    n = h3_varint_encode(hdr, sizeof(hdr), capsule_type);
    if (n < 0) return -1;
    if (buffer_append(&cap, hdr, (size_t)n) != 0) return -1;
    n = h3_varint_encode(hdr, sizeof(hdr), (uint64_t)len);
    if (n < 0) { buffer_free(&cap); return -1; }
    if (buffer_append(&cap, hdr, (size_t)n) != 0 ||
        (len && buffer_append(&cap, payload, len) != 0) ||
        h3_frame_encode(&frame, H3_FRAME_DATA, (const uint8_t *)cap.data,
                        cap.len) != 0) {
        buffer_free(&cap);
        buffer_free(&frame);
        return -1;
    }
    buffer_free(&cap);
    rc = h3_send(h3, session_id, (const uint8_t *)frame.data, frame.len,
                 fin) == 0 ? 0 : -1;
    buffer_free(&frame);
    return rc;
}

int h3_conn_wt_session_active(const H3Conn *h3, uint64_t session_id) {
    return h3_wt_session_active(h3, session_id);
}

