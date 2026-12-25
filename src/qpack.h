#ifndef MF_QPACK_H
#define MF_QPACK_H

#include "hpack.h"
#include "util.h"

#include <stddef.h>
#include <stdint.h>

/* QPACK field compression (RFC 9204).
 *
 * Decoder: full static/dynamic table support, encoder-stream instruction
 * processing (streaming feed with partial-instruction buffering), all five
 * field line representations, dynamic table capacity updates/eviction and
 * Required Insert Count / Base reconstruction. The decoder is configured with
 * the maximum dynamic table capacity advertised to the peer.
 *
 * Encoder: literal-only by default (Required Insert Count = 0, Base = 0)
 * using the QPACK static table for indexed lines and static-name references;
 * optionally configured from the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY and
 * SETTINGS_QPACK_BLOCKED_STREAMS to maintain a dynamic table, emit encoder-
 * stream insert instructions, reference acknowledged/blocked entries within
 * the peer's blocked-stream budget, and track per-section references via
 * decoder-stream Section Acknowledgments/Cancellations/Insert Count
 * Increments. Table capacity and pending inserts are bounded.
 */

#define QPACK_STATIC_COUNT 99
#define QPACK_MAX_FIELD_BYTES (64u * 1024u)

/* Return codes for decode/section/stream helpers. */
#define QPACK_ERR_INVALID    (-1)
#define QPACK_ERR_BLOCKED    (-2)  /* Required Insert Count not yet received */

typedef struct {
    char *name;
    size_t name_len;
    char *value;
    size_t value_len;
    size_t size;              /* name_len + value_len + 32 */
} QpackEntry;

typedef struct {
    QpackEntry *entries;      /* oldest (lowest absolute index) first */
    size_t count;
    size_t cap;
    size_t size;              /* sum of entry sizes */
    size_t capacity;          /* current dynamic table capacity */
    size_t max_capacity;      /* maximum capacity set by local SETTINGS */
    uint64_t insert_count;    /* total entries ever inserted */
    Buffer enc_pending;       /* partial encoder-stream instruction bytes */
    int failed;
} QpackDecoder;

typedef struct {
    Buffer dec_pending;       /* partial decoder-stream instruction bytes */
    Buffer stream;            /* pending encoder-stream instructions */
    int failed;
    uint64_t max_capacity;    /* peer SETTINGS_QPACK_MAX_TABLE_CAPACITY */
    size_t capacity;          /* current dynamic table capacity */
    QpackEntry *entries;      /* oldest first */
    size_t count;
    size_t cap;
    size_t size;
    uint64_t insert_count;    /* total inserts ever */
    uint64_t known_received;  /* acknowledges from decoder stream */
    uint64_t peer_blocked_streams;
    void *pending;            /* outstanding reference/ack records */
    size_t pending_count;
    uint16_t *refs;           /* outstanding references per table entry */
    size_t refs_cap;
} QpackEncoder;

/* --- static table --- */
const char *qpack_static_name(size_t index, size_t *len);
const char *qpack_static_value(size_t index, size_t *len);
/* Exact (name,value) static match, or -1. */
int qpack_static_find(const char *name, size_t name_len,
                      const char *value, size_t value_len);
/* First static entry with matching name, or -1. */
int qpack_static_find_name(const char *name, size_t name_len);

/* --- decoder --- */
void qpack_decoder_init(QpackDecoder *dec, size_t max_capacity);
void qpack_decoder_destroy(QpackDecoder *dec);
/* Feed bytes from the peer's encoder stream (type 0x02). Incomplete trailing
 * instructions are buffered until more bytes arrive. Returns 0 on success
 * (including buffered incomplete input), -1 on a QPACK encoder stream error. */
int qpack_decoder_feed_encoder(QpackDecoder *dec,
                               const uint8_t *data, size_t len);
size_t qpack_decoder_encoder_pending(const QpackDecoder *dec);
/* Decode one complete encoded field section. On success fills up to outcap
 * HHeader entries (heap strings, free with hpack_headers_free()), *outcount,
 * and optionally the decoded Required Insert Count. Returns 0, -1 on
 * decompression failure, or QPACK_ERR_BLOCKED when entries are missing. */
int qpack_decoder_decode_section(QpackDecoder *dec,
                                 const uint8_t *block, size_t block_len,
                                 HHeader *out, size_t outcap,
                                 size_t *outcount, size_t max_list_size,
                                 uint64_t *req_insert_count);

/* Build decoder-stream instructions (peer's encoder consumes these). */
int qpack_encode_section_ack(Buffer *out, uint64_t stream_id);
int qpack_encode_stream_cancel(Buffer *out, uint64_t stream_id);
int qpack_encode_insert_count_increment(Buffer *out, uint64_t increment);

/* --- encoder (literal or dynamic table) --- */
void qpack_encoder_init(QpackEncoder *enc);
void qpack_encoder_destroy(QpackEncoder *enc);
/* Configure from the peer's SETTINGS: QPACK_MAX_TABLE_CAPACITY and
 * QPACK_BLOCKED_STREAMS. Emits Set Dynamic Table Capacity on the pending
 * encoder stream when a nonzero table is enabled. */
int qpack_encoder_set_peer_settings(QpackEncoder *enc, uint64_t max_capacity,
                                    uint64_t blocked_streams);
/* Append and consume pending encoder-stream instructions (type 0x02). */
int qpack_encoder_take_stream(QpackEncoder *enc, Buffer *out);
/* Encode fields as a complete field section. Uses the dynamic table when
 * configured and references entries safely within the peer's blocked-stream
 * budget. `stream_id` identifies the request stream for blocked-stream
 * accounting; use QPACK_NO_STREAM for non-request/stateless encoding. */
#define QPACK_NO_STREAM UINT64_MAX
int qpack_encode_section_stream(QpackEncoder *enc, uint64_t stream_id,
                                Buffer *out, const HpackField *fields,
                                size_t count, int use_huffman);
int qpack_encode_section(QpackEncoder *enc, Buffer *out,
                         const HpackField *fields, size_t count,
                         int use_huffman);
/* Feed bytes from the peer's decoder stream (type 0x03); buffers partials,
 * applies Section Acknowledgements / Cancellations / Insert Count Increments,
 * and validates instruction syntax. Returns 0 or -1. */
int qpack_encoder_feed_decoder(QpackEncoder *enc,
                               const uint8_t *data, size_t len);

#endif /* MF_QPACK_H */
