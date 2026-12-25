#include "deflate.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* RFC 1951 length/distance tables, canonical fixed codes and CRC32 table. */
static const uint8_t fixed_len_bits[288] = {
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    9, 9, 9, 9, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8,
};
static const uint16_t fixed_rev_code[288] = {
    0xc, 0x8c, 0x4c, 0xcc, 0x2c, 0xac, 0x6c, 0xec, 0x1c, 0x9c, 0x5c, 0xdc, 0x3c, 0xbc, 0x7c, 0xfc,
    0x2, 0x82, 0x42, 0xc2, 0x22, 0xa2, 0x62, 0xe2, 0x12, 0x92, 0x52, 0xd2, 0x32, 0xb2, 0x72, 0xf2,
    0xa, 0x8a, 0x4a, 0xca, 0x2a, 0xaa, 0x6a, 0xea, 0x1a, 0x9a, 0x5a, 0xda, 0x3a, 0xba, 0x7a, 0xfa,
    0x6, 0x86, 0x46, 0xc6, 0x26, 0xa6, 0x66, 0xe6, 0x16, 0x96, 0x56, 0xd6, 0x36, 0xb6, 0x76, 0xf6,
    0xe, 0x8e, 0x4e, 0xce, 0x2e, 0xae, 0x6e, 0xee, 0x1e, 0x9e, 0x5e, 0xde, 0x3e, 0xbe, 0x7e, 0xfe,
    0x1, 0x81, 0x41, 0xc1, 0x21, 0xa1, 0x61, 0xe1, 0x11, 0x91, 0x51, 0xd1, 0x31, 0xb1, 0x71, 0xf1,
    0x9, 0x89, 0x49, 0xc9, 0x29, 0xa9, 0x69, 0xe9, 0x19, 0x99, 0x59, 0xd9, 0x39, 0xb9, 0x79, 0xf9,
    0x5, 0x85, 0x45, 0xc5, 0x25, 0xa5, 0x65, 0xe5, 0x15, 0x95, 0x55, 0xd5, 0x35, 0xb5, 0x75, 0xf5,
    0xd, 0x8d, 0x4d, 0xcd, 0x2d, 0xad, 0x6d, 0xed, 0x1d, 0x9d, 0x5d, 0xdd, 0x3d, 0xbd, 0x7d, 0xfd,
    0x13, 0x113, 0x93, 0x193, 0x53, 0x153, 0xd3, 0x1d3, 0x33, 0x133, 0xb3, 0x1b3, 0x73, 0x173, 0xf3, 0x1f3,
    0xb, 0x10b, 0x8b, 0x18b, 0x4b, 0x14b, 0xcb, 0x1cb, 0x2b, 0x12b, 0xab, 0x1ab, 0x6b, 0x16b, 0xeb, 0x1eb,
    0x1b, 0x11b, 0x9b, 0x19b, 0x5b, 0x15b, 0xdb, 0x1db, 0x3b, 0x13b, 0xbb, 0x1bb, 0x7b, 0x17b, 0xfb, 0x1fb,
    0x7, 0x107, 0x87, 0x187, 0x47, 0x147, 0xc7, 0x1c7, 0x27, 0x127, 0xa7, 0x1a7, 0x67, 0x167, 0xe7, 0x1e7,
    0x17, 0x117, 0x97, 0x197, 0x57, 0x157, 0xd7, 0x1d7, 0x37, 0x137, 0xb7, 0x1b7, 0x77, 0x177, 0xf7, 0x1f7,
    0xf, 0x10f, 0x8f, 0x18f, 0x4f, 0x14f, 0xcf, 0x1cf, 0x2f, 0x12f, 0xaf, 0x1af, 0x6f, 0x16f, 0xef, 0x1ef,
    0x1f, 0x11f, 0x9f, 0x19f, 0x5f, 0x15f, 0xdf, 0x1df, 0x3f, 0x13f, 0xbf, 0x1bf, 0x7f, 0x17f, 0xff, 0x1ff,
    0x0, 0x40, 0x20, 0x60, 0x10, 0x50, 0x30, 0x70, 0x8, 0x48, 0x28, 0x68, 0x18, 0x58, 0x38, 0x78,
    0x4, 0x44, 0x24, 0x64, 0x14, 0x54, 0x34, 0x74, 0x3, 0x83, 0x43, 0xc3, 0x23, 0xa3, 0x63, 0xe3,
};
static const uint16_t len_base[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t len_extra_bits[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t dist_base[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t dist_extra_bits[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
static const uint32_t crc32_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du
};


uint32_t mf_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xffffffffu;
    size_t i;
    for (i = 0; i < len; i++)
        crc = crc32_table[(crc ^ p[i]) & 0xffu] ^ (crc >> 8);
    return crc ^ 0xffffffffu;
}

uint32_t mf_adler32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t s1 = 1, s2 = 0;
    while (len > 0) {
        size_t n = len > 5552 ? 5552 : len; /* RFC 1950 NMAX */
        size_t i;
        for (i = 0; i < n; i++) {
            s1 += p[i];
            s2 += s1;
        }
        s1 %= 65521u;
        s2 %= 65521u;
        p += n;
        len -= n;
    }
    return (s2 << 16) | s1;
}

typedef struct {
    Buffer *out;
    uint32_t bitbuf;
    unsigned bitcnt;
    int oom;
} BitWriter;

static void bw_put(BitWriter *bw, uint32_t val, unsigned nbits) {
    if (bw->oom || nbits == 0) return;
    bw->bitbuf |= (val & ((1u << nbits) - 1u)) << bw->bitcnt;
    bw->bitcnt += nbits;
    while (bw->bitcnt >= 8) {
        uint8_t b = (uint8_t)(bw->bitbuf & 0xffu);
        if (buffer_append(bw->out, &b, 1) != 0) {
            bw->oom = 1;
            return;
        }
        bw->bitbuf >>= 8;
        bw->bitcnt -= 8;
    }
}

static void bw_align_byte(BitWriter *bw) {
    if (bw->bitcnt == 0 || bw->oom) {
        bw->bitbuf = 0;
        bw->bitcnt = 0;
        return;
    }
    {
        uint8_t b = (uint8_t)(bw->bitbuf & 0xffu);
        if (buffer_append(bw->out, &b, 1) != 0) bw->oom = 1;
    }
    bw->bitbuf = 0;
    bw->bitcnt = 0;
}

#define MF_WIN_SIZE 32768
#define MF_WIN_MASK (MF_WIN_SIZE - 1)
#define MF_HASH_BITS 15
#define MF_HASH_SIZE (1u << MF_HASH_BITS)
#define MF_MIN_MATCH 3
#define MF_MAX_MATCH 258
#define MF_BLOCK_SIZE 65535

typedef struct {
    uint16_t lit_or_len;
    uint16_t dist; /* 0 = literal, else match distance 1..32768 */
} Token;

typedef struct {
    const uint8_t *data;
    size_t len;
    int32_t *head;      /* MF_HASH_SIZE */
    int32_t *prev;      /* MF_WIN_SIZE ring */
    int max_chain;
    size_t nice_match;
} Matcher;

static uint32_t hash3(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
    return (v * 2654435761u) >> (32 - MF_HASH_BITS);
}

/* Insert position pos and return previous chain head (older strings). */
static int32_t matcher_insert(Matcher *m, size_t pos) {
    uint32_t h = hash3(m->data + pos);
    int32_t old = m->head[h];
    m->prev[pos & MF_WIN_MASK] = old;
    m->head[h] = (int32_t)pos;
    return old;
}

static size_t find_match(const Matcher *m, int32_t chain, size_t pos,
                         size_t max_len, size_t *out_dist) {
    size_t best = 0;
    int32_t prev_cand = (int32_t)pos;
    int left = m->max_chain;
    while (chain >= 0 && left-- > 0) {
        size_t cand = (size_t)chain;
        size_t l = 0;
        /* Ring slot must not have been overwritten and chain strictly shrinks. */
        if (cand >= (size_t)prev_cand || pos - cand > 32767) break;
        prev_cand = chain;
        if (best > 0) {
            if (m->data[cand + best] != m->data[pos + best] ||
                m->data[cand] != m->data[pos] ||
                m->data[cand + 1] != m->data[pos + 1])
                goto next_cand;
        } else {
            if (m->data[cand] != m->data[pos] ||
                m->data[cand + 1] != m->data[pos + 1])
                goto next_cand;
        }
        while (l < max_len && m->data[cand + l] == m->data[pos + l]) l++;
        if (l > best) {
            best = l;
            *out_dist = pos - cand;
            if (l >= max_len || l >= m->nice_match) break;
        }
next_cand:
        chain = m->prev[cand & MF_WIN_MASK];
    }
    return best >= MF_MIN_MATCH ? best : 0;
}

static int length_code(size_t len, size_t *extra) {
    int lc = 28;
    while (lc > 0 && len < len_base[lc]) lc--;
    *extra = len - len_base[lc];
    return lc;
}

static int dist_code(size_t dist, size_t *extra) {
    int dc = 29;
    while (dc > 0 && dist < dist_base[dc]) dc--;
    *extra = dist - dist_base[dc];
    return dc;
}

static void emit_fixed_sym(BitWriter *bw, unsigned sym) {
    bw_put(bw, fixed_rev_code[sym], fixed_len_bits[sym]);
}


/* Build canonical Huffman lengths (<= max_bits) and bit-reversed codes. */
static uint16_t bitrev(uint32_t v, unsigned n) {
    uint16_t r = 0;
    while (n--) {
        r = (uint16_t)((r << 1) | (v & 1u));
        v >>= 1;
    }
    return r;
}

static void build_huffman(const uint32_t *freq_in, int n, int max_bits,
                          uint8_t *lens, uint16_t *rev_codes, int *n_codes) {
    uint32_t freq[288];
    int parent[576];
    uint32_t weight[576];
    int i, heap_size, max_depth = 0, nonzero = 0, first_nz = -1, second_nz = -1;

    if (n < 2) { *n_codes = 0; return; }
    for (i = 0; i < n; i++) {
        freq[i] = freq_in[i];
        lens[i] = 0;
        rev_codes[i] = 0;
        if (freq[i]) {
            nonzero++;
            if (first_nz < 0) first_nz = i;
            else if (second_nz < 0) second_nz = i;
        }
    }
    /* Guarantee at least two nonzero symbols so tree has >=2 leaves and depth>=1. */
    if (nonzero == 0) {
        freq[0] = 1; freq[1] = 1; nonzero = 2;
    } else if (nonzero == 1) {
        int z = (first_nz == 0) ? 1 : 0;
        freq[z] = 1; nonzero = 2;
    }

    for (;;) {
        int node_count = n, heap[576], h, b;
        /* Build min-heap of node indices 0..node_count-1. */
        for (h = 0; h < 2 * n; h++) { weight[h] = 0; parent[h] = -1; }
        heap_size = 0;
        for (i = 0; i < n; i++) {
            if (freq[i]) {
                int cur = heap_size++;
                weight[i] = freq[i];
                while (cur > 0) {
                    int par = (cur - 1) / 2;
                    if (weight[heap[par]] <= weight[i]) break;
                    heap[cur] = heap[par];
                    cur = par;
                }
                heap[cur] = i;
            }
        }
        /* Standard heap sift-down helper inlined via macro-free loop below. */
        for (b = 0; b < nonzero - 1; b++) {
            int a_idx, b_idx, new_idx, cur;
            /* pop min -> a_idx */
            a_idx = heap[0];
            heap_size--;
            heap[0] = heap[heap_size];
            cur = 0;
            for (;;) {
                int l = 2 * cur + 1, r = l + 1, smallest = cur;
                if (l < heap_size && weight[heap[l]] < weight[heap[smallest]]) smallest = l;
                if (r < heap_size && weight[heap[r]] < weight[heap[smallest]]) smallest = r;
                if (smallest == cur) break;
                { int t = heap[cur]; heap[cur] = heap[smallest]; heap[smallest] = t; }
                cur = smallest;
            }
            /* pop min -> b_idx */
            b_idx = heap[0];
            heap_size--;
            if (heap_size > 0) {
                heap[0] = heap[heap_size];
                cur = 0;
                for (;;) {
                    int l = 2 * cur + 1, r = l + 1, smallest = cur;
                    if (l < heap_size && weight[heap[l]] < weight[heap[smallest]]) smallest = l;
                    if (r < heap_size && weight[heap[r]] < weight[heap[smallest]]) smallest = r;
                    if (smallest == cur) break;
                    { int t = heap[cur]; heap[cur] = heap[smallest]; heap[smallest] = t; }
                    cur = smallest;
                }
            }
            new_idx = node_count++;
            weight[new_idx] = weight[a_idx] + weight[b_idx];
            parent[a_idx] = new_idx;
            parent[b_idx] = new_idx;
            parent[new_idx] = -1;
            /* push new_idx */
            cur = heap_size++;
            {
                uint32_t w = weight[new_idx];
                while (cur > 0) {
                    int par = (cur - 1) / 2;
                    if (weight[heap[par]] <= w) break;
                    heap[cur] = heap[par];
                    cur = par;
                }
                heap[cur] = new_idx;
            }
        }
        max_depth = 0;
        for (i = 0; i < n; i++) {
            if (freq[i]) {
                int d = 0, p = i;
                while (parent[p] != -1) { d++; p = parent[p]; }
                lens[i] = (uint8_t)d;
                if (d > max_depth) max_depth = d;
            }
        }
        if (max_depth <= max_bits) break;
        /* Scale nonzero frequencies down until depth fits limit. */
        for (i = 0; i < n; i++) {
            if (freq[i]) {
                freq[i] = (freq[i] + 1u) >> 1;
                if (!freq[i]) freq[i] = 1;
            }
        }
    }

    {
        uint16_t bl_count[16] = {0}, next_code[16] = {0};
        unsigned code = 0, bits;
        for (i = 0; i < n; i++) if (lens[i]) bl_count[lens[i]]++;
        for (bits = 1; bits <= (unsigned)max_bits; bits++) {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = (uint16_t)code;
        }
        *n_codes = n;
        for (i = 0; i < n; i++) {
            if (lens[i]) rev_codes[i] = bitrev(next_code[lens[i]]++, lens[i]);
        }
    }
}

static const uint8_t cl_order[19] = {
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
};

typedef struct {
    uint8_t sym;
    uint8_t ebits;
    uint16_t eval;
} RleItem;

int mf_deflate_raw(const void *input, size_t len, Buffer *out, int level) {
    const uint8_t *data = (const uint8_t *)input;
    BitWriter bw = {out, 0, 0, 0};
    Matcher m;
    Token *tokens;
    size_t bstart = 0;
    size_t start_out_len = out->len;
    int lazy_checked_next;

    if (level <= 0) level = 6;
    if (level > 9) level = 9;

    tokens = (Token *)malloc(MF_BLOCK_SIZE * sizeof(Token));
    m.head = (int32_t *)malloc(MF_HASH_SIZE * sizeof(int32_t));
    m.prev = (int32_t *)malloc(MF_WIN_SIZE * sizeof(int32_t));
    if (!tokens || !m.head || !m.prev) {
        free(tokens);
        free(m.head);
        free(m.prev);
        return -1;
    }
    memset(m.head, 0xff, MF_HASH_SIZE * sizeof(int32_t));
    memset(m.prev, 0xff, MF_WIN_SIZE * sizeof(int32_t));
    m.data = data;
    m.len = len;
    if (level <= 2) {
        m.max_chain = 8;
        m.nice_match = 32;
    } else if (level <= 5) {
        m.max_chain = 64;
        m.nice_match = 128;
    } else if (level <= 7) {
        m.max_chain = 128;
        m.nice_match = 200;
    } else {
        m.max_chain = 512;
        m.nice_match = 258;
    }

    do {
        size_t bend = bstart + MF_BLOCK_SIZE;
        size_t pos, i;
        size_t ntok = 0;
        uint32_t lit_freq[286], dist_freq[30];
        uint8_t lit_lens[286], dist_lens[30], cl_lens[19];
        uint16_t lit_codes[286], dist_codes[30], cl_codes[19];
        uint8_t all_lens[286 + 30];
        RleItem rle[400];
        size_t n_rle = 0;
        size_t dyn_bits, fixed_bits = 3 + fixed_len_bits[256];
        size_t stored_bits;
        unsigned bfinal, pad, hlit = 286, hdist = 30, hclen = 19;
        size_t hlit_n = 286, hdist_n = 30, hclen_n = 19;
        int ncl_codes, nlit_codes, ndist_codes;
        int have_chain = 0;
        int32_t chain_head = -1;

        if (bend > len) bend = len;
        memset(lit_freq, 0, sizeof(lit_freq));
        memset(dist_freq, 0, sizeof(dist_freq));

        pos = bstart;
        while (pos < bend) {
            size_t max_len = bend - pos;
            size_t best_dist = 0, best_len = 0;
            if (max_len > MF_MAX_MATCH) max_len = MF_MAX_MATCH;
            if (!have_chain) {
                chain_head = (pos + 2 < len) ? matcher_insert(&m, pos) : -1;
            }
            have_chain = 0;

            if (pos + 2 < bend)
                best_len = find_match(&m, chain_head, pos, max_len, &best_dist);

            lazy_checked_next = 0;
            if (best_len >= MF_MIN_MATCH && level >= 4 &&
                best_len < m.nice_match && pos + 1 + 2 < bend) {
                size_t ndist = 0;
                size_t nmax = bend - (pos + 1);
                size_t nlen;
                int32_t nh = matcher_insert(&m, pos + 1);
                lazy_checked_next = 1;
                if (nmax > MF_MAX_MATCH) nmax = MF_MAX_MATCH;
                nlen = find_match(&m, nh, pos + 1, nmax, &ndist);
                if (nlen > best_len) {
                    tokens[ntok].lit_or_len = (uint16_t)data[pos];
                    tokens[ntok].dist = 0;
                    ntok++;
                    lit_freq[data[pos]]++;
                    pos++;
                    have_chain = 1;
                    chain_head = nh;
                    continue;
                }
            }

            if (best_len >= MF_MIN_MATCH) {
                size_t lex, dex;
                int lc = length_code(best_len, &lex);
                int dc = dist_code(best_dist, &dex);
                size_t k, ins_start = lazy_checked_next ? pos + 2 : pos + 1;
                tokens[ntok].lit_or_len = (uint16_t)best_len;
                tokens[ntok].dist = (uint16_t)best_dist;
                ntok++;
                lit_freq[257 + lc]++;
                dist_freq[dc]++;
                for (k = ins_start; k < pos + best_len; k++) {
                    if (k + 2 < len) matcher_insert(&m, k);
                }
                pos += best_len;
            } else {
                tokens[ntok].lit_or_len = (uint16_t)data[pos];
                tokens[ntok].dist = 0;
                ntok++;
                lit_freq[data[pos]]++;
                pos++;
            }
        }
        lit_freq[256] = 1; /* end-of-block */

        build_huffman(lit_freq, 286, 15, lit_lens, lit_codes, &nlit_codes);
        build_huffman(dist_freq, 30, 15, dist_lens, dist_codes, &ndist_codes);
        (void)nlit_codes; (void)ndist_codes;

        while (hlit_n > 257 && lit_lens[hlit_n - 1] == 0) hlit_n--;
        while (hdist_n > 1 && dist_lens[hdist_n - 1] == 0) hdist_n--;
        hlit = (unsigned)(hlit_n - 257);
        hdist = (unsigned)(hdist_n - 1);
        memcpy(all_lens, lit_lens, hlit_n);
        memcpy(all_lens + hlit_n, dist_lens, hdist_n);

        /* Run-length encode code lengths per RFC 1951 §3.2.7. */
        {
            uint32_t cl_freq[19];
            size_t k = 0, total = hlit_n + hdist_n;
            memset(cl_freq, 0, sizeof(cl_freq));
            while (k < total) {
                unsigned cur = all_lens[k];
                size_t run = 1;
                while (k + run < total && all_lens[k + run] == cur && run < 138) run++;
                if (cur == 0) {
                    while (run >= 11) {
                        size_t r = run > 138 ? 138 : run;
                        rle[n_rle].sym = 18;
                        rle[n_rle].ebits = 7;
                        rle[n_rle].eval = (uint16_t)(r - 11);
                        cl_freq[18]++;
                        n_rle++;
                        k += r;
                        run -= r;
                    }
                    while (run >= 3) {
                        size_t r = run > 10 ? 10 : run;
                        rle[n_rle].sym = 17;
                        rle[n_rle].ebits = 3;
                        rle[n_rle].eval = (uint16_t)(r - 3);
                        cl_freq[17]++;
                        n_rle++;
                        k += r;
                        run -= r;
                    }
                    while (run > 0) {
                        rle[n_rle].sym = 0;
                        rle[n_rle].ebits = 0;
                        rle[n_rle].eval = 0;
                        cl_freq[0]++;
                        n_rle++;
                        k++;
                        run--;
                    }
                } else {
                    rle[n_rle].sym = (uint8_t)cur;
                    rle[n_rle].ebits = 0;
                    rle[n_rle].eval = 0;
                    cl_freq[cur]++;
                    n_rle++;
                    k++;
                    run--;
                    while (run >= 3) {
                        size_t r = run > 6 ? 6 : run;
                        rle[n_rle].sym = 16;
                        rle[n_rle].ebits = 2;
                        rle[n_rle].eval = (uint16_t)(r - 3);
                        cl_freq[16]++;
                        n_rle++;
                        k += r;
                        run -= r;
                    }
                    while (run > 0) {
                        rle[n_rle].sym = (uint8_t)cur;
                        rle[n_rle].ebits = 0;
                        rle[n_rle].eval = 0;
                        cl_freq[cur]++;
                        n_rle++;
                        k++;
                        run--;
                    }
                }
            }
            build_huffman(cl_freq, 19, 7, cl_lens, cl_codes, &ncl_codes);
            (void)ncl_codes;
        }
        while (hclen_n > 4 && cl_lens[cl_order[hclen_n - 1]] == 0) hclen_n--;
        hclen = (unsigned)(hclen_n - 4);

        dyn_bits = 3 + 5 + 5 + 4 + 3 * hclen_n;
        for (i = 0; i < n_rle; i++)
            dyn_bits += cl_lens[rle[i].sym] + rle[i].ebits;
        dyn_bits += lit_lens[256];
        for (i = 0; i < ntok; i++) {
            if (tokens[i].dist == 0) {
                unsigned sym = tokens[i].lit_or_len;
                dyn_bits += lit_lens[sym];
                fixed_bits += fixed_len_bits[sym];
            } else {
                size_t lex, dex;
                int lc = length_code(tokens[i].lit_or_len, &lex);
                int dc = dist_code(tokens[i].dist, &dex);
                dyn_bits += lit_lens[257 + lc] + len_extra_bits[lc] +
                            dist_lens[dc] + dist_extra_bits[dc];
                fixed_bits += fixed_len_bits[257 + lc] + len_extra_bits[lc] +
                              5 + dist_extra_bits[dc];
            }
        }

        bfinal = (bend == len) ? 1u : 0u;
        pad = (8u - ((bw.bitcnt + 3u) & 7u)) & 7u;
        stored_bits = 3u + pad + 32u + (bend - bstart) * 8u;

        if (dyn_bits <= fixed_bits && dyn_bits <= stored_bits) {
            bw_put(&bw, bfinal | 4u, 3); /* BTYPE=10 dynamic Huffman */
            bw_put(&bw, hlit, 5);
            bw_put(&bw, hdist, 5);
            bw_put(&bw, hclen, 4);
            for (i = 0; i < hclen_n; i++)
                bw_put(&bw, cl_lens[cl_order[i]], 3);
            for (i = 0; i < n_rle; i++) {
                bw_put(&bw, cl_codes[rle[i].sym], cl_lens[rle[i].sym]);
                if (rle[i].ebits)
                    bw_put(&bw, rle[i].eval, rle[i].ebits);
            }
            for (i = 0; i < ntok && !bw.oom; i++) {
                if (tokens[i].dist == 0) {
                    unsigned sym = tokens[i].lit_or_len;
                    bw_put(&bw, lit_codes[sym], lit_lens[sym]);
                } else {
                    size_t lex, dex;
                    int lc = length_code(tokens[i].lit_or_len, &lex);
                    int dc = dist_code(tokens[i].dist, &dex);
                    bw_put(&bw, lit_codes[257 + lc], lit_lens[257 + lc]);
                    bw_put(&bw, (uint32_t)lex, len_extra_bits[lc]);
                    bw_put(&bw, dist_codes[dc], dist_lens[dc]);
                    bw_put(&bw, (uint32_t)dex, dist_extra_bits[dc]);
                }
            }
            bw_put(&bw, lit_codes[256], lit_lens[256]);
        } else if (fixed_bits <= stored_bits) {
            bw_put(&bw, bfinal | 2u, 3); /* BTYPE=01 fixed Huffman */
            for (i = 0; i < ntok && !bw.oom; i++) {
                if (tokens[i].dist == 0) {
                    emit_fixed_sym(&bw, tokens[i].lit_or_len);
                } else {
                    size_t lex, dex;
                    int lc = length_code(tokens[i].lit_or_len, &lex);
                    int dc = dist_code(tokens[i].dist, &dex);
                    unsigned c = (unsigned)dc, r = 0;
                    int b;
                    emit_fixed_sym(&bw, (unsigned)(257 + lc));
                    bw_put(&bw, (uint32_t)lex, len_extra_bits[lc]);
                    for (b = 0; b < 5; b++) {
                        r = (r << 1) | (c & 1u);
                        c >>= 1;
                    }
                    bw_put(&bw, r, 5);
                    bw_put(&bw, (uint32_t)dex, dist_extra_bits[dc]);
                }
            }
            emit_fixed_sym(&bw, 256);
        } else {
            uint16_t blen16 = (uint16_t)(bend - bstart);
            uint16_t nlen16 = (uint16_t)~blen16;
            uint8_t hdr[4];
            bw_put(&bw, bfinal, 3); /* BTYPE=00 stored */
            bw_align_byte(&bw);
            hdr[0] = (uint8_t)(blen16 & 0xff);
            hdr[1] = (uint8_t)(blen16 >> 8);
            hdr[2] = (uint8_t)(nlen16 & 0xff);
            hdr[3] = (uint8_t)(nlen16 >> 8);
            if (buffer_append(out, hdr, 4) != 0 ||
                buffer_append(out, data + bstart, bend - bstart) != 0)
                bw.oom = 1;
        }
        bstart = bend;
    } while (bstart < len);

    bw_align_byte(&bw);
    free(tokens);
    free(m.head);
    free(m.prev);
    if (bw.oom) {
        out->len = start_out_len;
        return -1;
    }
    return 0;
}

int mf_zlib_compress(const void *data, size_t len, Buffer *out, int level) {
    size_t start = out->len;
    uint8_t hdr[2], trailer[4];
    unsigned flevel, flg;
    uint32_t adler;
    int cmf = 0x78;

    if (level <= 0) level = 6;
    flevel = (level <= 2) ? 0u : (level <= 5) ? 1u : (level <= 7) ? 2u : 3u;
    flg = flevel << 6;
    flg += (31u - (((unsigned)cmf * 256u + flg) % 31u)) % 31u;
    hdr[0] = (uint8_t)cmf;
    hdr[1] = (uint8_t)flg;
    adler = mf_adler32(data, len);
    trailer[0] = (uint8_t)(adler >> 24);
    trailer[1] = (uint8_t)(adler >> 16);
    trailer[2] = (uint8_t)(adler >> 8);
    trailer[3] = (uint8_t)adler;

    if (buffer_append(out, hdr, 2) != 0 ||
        mf_deflate_raw(data, len, out, level) != 0 ||
        buffer_append(out, trailer, 4) != 0) {
        out->len = start;
        return -1;
    }
    return 0;
}

int mf_gzip_compress(const void *data, size_t len, Buffer *out, int level) {
    static const uint8_t gzhdr[10] = {
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff
    };
    size_t start = out->len;
    uint8_t trailer[8];
    uint32_t crc = mf_crc32(data, len);
    uint32_t isize = (uint32_t)(len & 0xffffffffu);

    trailer[0] = (uint8_t)(crc & 0xff);
    trailer[1] = (uint8_t)((crc >> 8) & 0xff);
    trailer[2] = (uint8_t)((crc >> 16) & 0xff);
    trailer[3] = (uint8_t)((crc >> 24) & 0xff);
    trailer[4] = (uint8_t)(isize & 0xff);
    trailer[5] = (uint8_t)((isize >> 8) & 0xff);
    trailer[6] = (uint8_t)((isize >> 16) & 0xff);
    trailer[7] = (uint8_t)((isize >> 24) & 0xff);

    if (buffer_append(out, gzhdr, 10) != 0 ||
        mf_deflate_raw(data, len, out, level) != 0 ||
        buffer_append(out, trailer, 8) != 0) {
        out->len = start;
        return -1;
    }
    return 0;
}
