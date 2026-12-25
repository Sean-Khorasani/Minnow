/* HPACK header compression for HTTP/2.
 *
 * Implements RFC 7541 (May 2015) completely:
 *   - Section 4: static + dynamic table (Appendix A / B tables verbatim),
 *     size accounting (|name| + |value| + 32), eviction, SETTINGS size caps,
 *     and Dynamic Table Size Update instructions.
 *   - Section 5: prefixed integers (with overflow protection) and string
 *     literals with Huffman coding (Appendix B codes; EOS forbidden in data,
 *     strict <8-bit all-ones EOS-prefix padding validation).
 *   - Section 6: Indexed, Literal with Incremental Indexing, Literal without
 *     Indexing, and Literal Never Indexed representations, both directions.
 *
 * Cross-checked against the official RFC 7541 Appendix C vectors in
 * test/hpack_vectors.h (test/test_hpack_h2.c).
 */
#define _GNU_SOURCE
#include "hpack.h"

#include <stdlib.h>
#include <string.h>

/* ---------- RFC 7541 Appendix A static table (1-based indices 1..61) ---------- */

typedef struct {
    const char *name;
    size_t name_len;
    const char *value;
    size_t value_len;
} StaticEntry;

#define SE(n, v) { (n), sizeof(n) - 1u, (v), sizeof(v) - 1u }
static const StaticEntry static_table[61] = {
    SE(":authority", ""),
    SE(":method", "GET"),
    SE(":method", "POST"),
    SE(":path", "/"),
    SE(":path", "/index.html"),
    SE(":scheme", "http"),
    SE(":scheme", "https"),
    SE(":status", "200"),
    SE(":status", "204"),
    SE(":status", "206"),
    SE(":status", "304"),
    SE(":status", "400"),
    SE(":status", "404"),
    SE(":status", "500"),
    SE("accept-charset", ""),
    SE("accept-encoding", "gzip, deflate"),
    SE("accept-language", ""),
    SE("accept-ranges", ""),
    SE("accept", ""),
    SE("access-control-allow-origin", ""),
    SE("age", ""),
    SE("allow", ""),
    SE("authorization", ""),
    SE("cache-control", ""),
    SE("content-disposition", ""),
    SE("content-encoding", ""),
    SE("content-language", ""),
    SE("content-length", ""),
    SE("content-location", ""),
    SE("content-range", ""),
    SE("content-type", ""),
    SE("cookie", ""),
    SE("date", ""),
    SE("etag", ""),
    SE("expect", ""),
    SE("expires", ""),
    SE("from", ""),
    SE("host", ""),
    SE("if-match", ""),
    SE("if-modified-since", ""),
    SE("if-none-match", ""),
    SE("if-range", ""),
    SE("if-unmodified-since", ""),
    SE("last-modified", ""),
    SE("link", ""),
    SE("location", ""),
    SE("max-forwards", ""),
    SE("proxy-authenticate", ""),
    SE("proxy-authorization", ""),
    SE("range", ""),
    SE("referer", ""),
    SE("refresh", ""),
    SE("retry-after", ""),
    SE("server", ""),
    SE("set-cookie", ""),
    SE("strict-transport-security", ""),
    SE("transfer-encoding", ""),
    SE("user-agent", ""),
    SE("vary", ""),
    SE("via", ""),
    SE("www-authenticate", "")
};
#undef SE

/* HPACK Huffman code table from RFC 7541 Appendix B (codes + lengths + trie). */
static const uint32_t huff_code[257] = {
    0x1ff8u, 0x7fffd8u, 0xfffffe2u, 0xfffffe3u, 0xfffffe4u, 0xfffffe5u,
    0xfffffe6u, 0xfffffe7u, 0xfffffe8u, 0xffffeau, 0x3ffffffcu, 0xfffffe9u,
    0xfffffeau, 0x3ffffffdu, 0xfffffebu, 0xfffffecu, 0xfffffedu, 0xfffffeeu,
    0xfffffefu, 0xffffff0u, 0xffffff1u, 0xffffff2u, 0x3ffffffeu, 0xffffff3u,
    0xffffff4u, 0xffffff5u, 0xffffff6u, 0xffffff7u, 0xffffff8u, 0xffffff9u,
    0xffffffau, 0xffffffbu, 0x14u, 0x3f8u, 0x3f9u, 0xffau,
    0x1ff9u, 0x15u, 0xf8u, 0x7fau, 0x3fau, 0x3fbu,
    0xf9u, 0x7fbu, 0xfau, 0x16u, 0x17u, 0x18u,
    0x0u, 0x1u, 0x2u, 0x19u, 0x1au, 0x1bu,
    0x1cu, 0x1du, 0x1eu, 0x1fu, 0x5cu, 0xfbu,
    0x7ffcu, 0x20u, 0xffbu, 0x3fcu, 0x1ffau, 0x21u,
    0x5du, 0x5eu, 0x5fu, 0x60u, 0x61u, 0x62u,
    0x63u, 0x64u, 0x65u, 0x66u, 0x67u, 0x68u,
    0x69u, 0x6au, 0x6bu, 0x6cu, 0x6du, 0x6eu,
    0x6fu, 0x70u, 0x71u, 0x72u, 0xfcu, 0x73u,
    0xfdu, 0x1ffbu, 0x7fff0u, 0x1ffcu, 0x3ffcu, 0x22u,
    0x7ffdu, 0x3u, 0x23u, 0x4u, 0x24u, 0x5u,
    0x25u, 0x26u, 0x27u, 0x6u, 0x74u, 0x75u,
    0x28u, 0x29u, 0x2au, 0x7u, 0x2bu, 0x76u,
    0x2cu, 0x8u, 0x9u, 0x2du, 0x77u, 0x78u,
    0x79u, 0x7au, 0x7bu, 0x7ffeu, 0x7fcu, 0x3ffdu,
    0x1ffdu, 0xffffffcu, 0xfffe6u, 0x3fffd2u, 0xfffe7u, 0xfffe8u,
    0x3fffd3u, 0x3fffd4u, 0x3fffd5u, 0x7fffd9u, 0x3fffd6u, 0x7fffdau,
    0x7fffdbu, 0x7fffdcu, 0x7fffddu, 0x7fffdeu, 0xffffebu, 0x7fffdfu,
    0xffffecu, 0xffffedu, 0x3fffd7u, 0x7fffe0u, 0xffffeeu, 0x7fffe1u,
    0x7fffe2u, 0x7fffe3u, 0x7fffe4u, 0x1fffdcu, 0x3fffd8u, 0x7fffe5u,
    0x3fffd9u, 0x7fffe6u, 0x7fffe7u, 0xffffefu, 0x3fffdau, 0x1fffddu,
    0xfffe9u, 0x3fffdbu, 0x3fffdcu, 0x7fffe8u, 0x7fffe9u, 0x1fffdeu,
    0x7fffeau, 0x3fffddu, 0x3fffdeu, 0xfffff0u, 0x1fffdfu, 0x3fffdfu,
    0x7fffebu, 0x7fffecu, 0x1fffe0u, 0x1fffe1u, 0x3fffe0u, 0x1fffe2u,
    0x7fffedu, 0x3fffe1u, 0x7fffeeu, 0x7fffefu, 0xfffeau, 0x3fffe2u,
    0x3fffe3u, 0x3fffe4u, 0x7ffff0u, 0x3fffe5u, 0x3fffe6u, 0x7ffff1u,
    0x3ffffe0u, 0x3ffffe1u, 0xfffebu, 0x7fff1u, 0x3fffe7u, 0x7ffff2u,
    0x3fffe8u, 0x1ffffecu, 0x3ffffe2u, 0x3ffffe3u, 0x3ffffe4u, 0x7ffffdeu,
    0x7ffffdfu, 0x3ffffe5u, 0xfffff1u, 0x1ffffedu, 0x7fff2u, 0x1fffe3u,
    0x3ffffe6u, 0x7ffffe0u, 0x7ffffe1u, 0x3ffffe7u, 0x7ffffe2u, 0xfffff2u,
    0x1fffe4u, 0x1fffe5u, 0x3ffffe8u, 0x3ffffe9u, 0xffffffdu, 0x7ffffe3u,
    0x7ffffe4u, 0x7ffffe5u, 0xfffecu, 0xfffff3u, 0xfffedu, 0x1fffe6u,
    0x3fffe9u, 0x1fffe7u, 0x1fffe8u, 0x7ffff3u, 0x3fffeau, 0x3fffebu,
    0x1ffffeeu, 0x1ffffefu, 0xfffff4u, 0xfffff5u, 0x3ffffeau, 0x7ffff4u,
    0x3ffffebu, 0x7ffffe6u, 0x3ffffecu, 0x3ffffedu, 0x7ffffe7u, 0x7ffffe8u,
    0x7ffffe9u, 0x7ffffeau, 0x7ffffebu, 0xffffffeu, 0x7ffffecu, 0x7ffffedu,
    0x7ffffeeu, 0x7ffffefu, 0x7fffff0u, 0x3ffffeeu, 0x3fffffffu
};
static const uint8_t huff_nbits[257] = {
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
    30
};
typedef struct { int16_t next[2]; int16_t sym; } HuffNode;
#define HUFF_NODE_COUNT 513
static const HuffNode huff_nodes[HUFF_NODE_COUNT] = {
    { {98, 1}, -1},
    { {151, 2}, -1},
    { {173, 3}, -1},
    { {204, 4}, -1},
    { {263, 5}, -1},
    { {113, 6}, -1},
    { {211, 7}, -1},
    { {104, 8}, -1},
    { {116, 9}, -1},
    { {108, 10}, -1},
    { {11, 14}, -1},
    { {12, 166}, -1},
    { {13, 111}, -1},
    { {-1, -1}, 0},
    { {220, 15}, -1},
    { {222, 16}, -1},
    { {158, 17}, -1},
    { {270, 18}, -1},
    { {216, 19}, -1},
    { {279, 20}, -1},
    { {21, 27}, -1},
    { {377, 22}, -1},
    { {414, 23}, -1},
    { {24, 301}, -1},
    { {25, 298}, -1},
    { {26, 295}, -1},
    { {-1, -1}, 1},
    { {314, 28}, -1},
    { {50, 29}, -1},
    { {362, 30}, -1},
    { {403, 31}, -1},
    { {440, 32}, -1},
    { {33, 55}, -1},
    { {34, 46}, -1},
    { {35, 39}, -1},
    { {510, 36}, -1},
    { {37, 38}, -1},
    { {-1, -1}, 2},
    { {-1, -1}, 3},
    { {40, 43}, -1},
    { {41, 42}, -1},
    { {-1, -1}, 4},
    { {-1, -1}, 5},
    { {44, 45}, -1},
    { {-1, -1}, 6},
    { {-1, -1}, 7},
    { {47, 67}, -1},
    { {48, 63}, -1},
    { {49, 62}, -1},
    { {-1, -1}, 8},
    { {396, 51}, -1},
    { {52, 309}, -1},
    { {486, 53}, -1},
    { {54, 307}, -1},
    { {-1, -1}, 9},
    { {74, 56}, -1},
    { {91, 57}, -1},
    { {274, 58}, -1},
    { {502, 59}, -1},
    { {60, 81}, -1},
    { {61, 65}, -1},
    { {-1, -1}, 10},
    { {-1, -1}, 11},
    { {64, 66}, -1},
    { {-1, -1}, 12},
    { {-1, -1}, 13},
    { {-1, -1}, 14},
    { {68, 71}, -1},
    { {69, 70}, -1},
    { {-1, -1}, 15},
    { {-1, -1}, 16},
    { {72, 73}, -1},
    { {-1, -1}, 17},
    { {-1, -1}, 18},
    { {75, 84}, -1},
    { {76, 79}, -1},
    { {77, 78}, -1},
    { {-1, -1}, 19},
    { {-1, -1}, 20},
    { {80, 83}, -1},
    { {-1, -1}, 21},
    { {82, 512}, -1},
    { {-1, -1}, 22},
    { {-1, -1}, 23},
    { {85, 88}, -1},
    { {86, 87}, -1},
    { {-1, -1}, 24},
    { {-1, -1}, 25},
    { {89, 90}, -1},
    { {-1, -1}, 26},
    { {-1, -1}, 27},
    { {92, 95}, -1},
    { {93, 94}, -1},
    { {-1, -1}, 28},
    { {-1, -1}, 29},
    { {96, 97}, -1},
    { {-1, -1}, 30},
    { {-1, -1}, 31},
    { {133, 99}, -1},
    { {100, 129}, -1},
    { {258, 101}, -1},
    { {102, 126}, -1},
    { {103, 112}, -1},
    { {-1, -1}, 32},
    { {105, 119}, -1},
    { {106, 107}, -1},
    { {-1, -1}, 33},
    { {-1, -1}, 34},
    { {271, 109}, -1},
    { {110, 164}, -1},
    { {-1, -1}, 35},
    { {-1, -1}, 36},
    { {-1, -1}, 37},
    { {114, 124}, -1},
    { {115, 122}, -1},
    { {-1, -1}, 38},
    { {165, 117}, -1},
    { {118, 123}, -1},
    { {-1, -1}, 39},
    { {120, 121}, -1},
    { {-1, -1}, 40},
    { {-1, -1}, 41},
    { {-1, -1}, 42},
    { {-1, -1}, 43},
    { {125, 157}, -1},
    { {-1, -1}, 44},
    { {127, 128}, -1},
    { {-1, -1}, 45},
    { {-1, -1}, 46},
    { {130, 144}, -1},
    { {131, 141}, -1},
    { {132, 140}, -1},
    { {-1, -1}, 47},
    { {134, 229}, -1},
    { {135, 138}, -1},
    { {136, 137}, -1},
    { {-1, -1}, 48},
    { {-1, -1}, 49},
    { {139, 227}, -1},
    { {-1, -1}, 50},
    { {-1, -1}, 51},
    { {142, 143}, -1},
    { {-1, -1}, 52},
    { {-1, -1}, 53},
    { {145, 148}, -1},
    { {146, 147}, -1},
    { {-1, -1}, 54},
    { {-1, -1}, 55},
    { {149, 150}, -1},
    { {-1, -1}, 56},
    { {-1, -1}, 57},
    { {160, 152}, -1},
    { {246, 153}, -1},
    { {256, 154}, -1},
    { {155, 170}, -1},
    { {156, 169}, -1},
    { {-1, -1}, 58},
    { {-1, -1}, 59},
    { {159, 226}, -1},
    { {-1, -1}, 60},
    { {161, 232}, -1},
    { {162, 224}, -1},
    { {163, 168}, -1},
    { {-1, -1}, 61},
    { {-1, -1}, 62},
    { {-1, -1}, 63},
    { {167, 215}, -1},
    { {-1, -1}, 64},
    { {-1, -1}, 65},
    { {-1, -1}, 66},
    { {171, 172}, -1},
    { {-1, -1}, 67},
    { {-1, -1}, 68},
    { {174, 189}, -1},
    { {175, 182}, -1},
    { {176, 179}, -1},
    { {177, 178}, -1},
    { {-1, -1}, 69},
    { {-1, -1}, 70},
    { {180, 181}, -1},
    { {-1, -1}, 71},
    { {-1, -1}, 72},
    { {183, 186}, -1},
    { {184, 185}, -1},
    { {-1, -1}, 73},
    { {-1, -1}, 74},
    { {187, 188}, -1},
    { {-1, -1}, 75},
    { {-1, -1}, 76},
    { {190, 197}, -1},
    { {191, 194}, -1},
    { {192, 193}, -1},
    { {-1, -1}, 77},
    { {-1, -1}, 78},
    { {195, 196}, -1},
    { {-1, -1}, 79},
    { {-1, -1}, 80},
    { {198, 201}, -1},
    { {199, 200}, -1},
    { {-1, -1}, 81},
    { {-1, -1}, 82},
    { {202, 203}, -1},
    { {-1, -1}, 83},
    { {-1, -1}, 84},
    { {205, 242}, -1},
    { {206, 209}, -1},
    { {207, 208}, -1},
    { {-1, -1}, 85},
    { {-1, -1}, 86},
    { {210, 213}, -1},
    { {-1, -1}, 87},
    { {212, 214}, -1},
    { {-1, -1}, 88},
    { {-1, -1}, 89},
    { {-1, -1}, 90},
    { {-1, -1}, 91},
    { {217, 286}, -1},
    { {218, 276}, -1},
    { {219, 410}, -1},
    { {-1, -1}, 92},
    { {221, 273}, -1},
    { {-1, -1}, 93},
    { {223, 272}, -1},
    { {-1, -1}, 94},
    { {225, 228}, -1},
    { {-1, -1}, 95},
    { {-1, -1}, 96},
    { {-1, -1}, 97},
    { {-1, -1}, 98},
    { {230, 240}, -1},
    { {231, 235}, -1},
    { {-1, -1}, 99},
    { {233, 237}, -1},
    { {234, 236}, -1},
    { {-1, -1}, 100},
    { {-1, -1}, 101},
    { {-1, -1}, 102},
    { {238, 239}, -1},
    { {-1, -1}, 103},
    { {-1, -1}, 104},
    { {241, 252}, -1},
    { {-1, -1}, 105},
    { {243, 254}, -1},
    { {244, 245}, -1},
    { {-1, -1}, 106},
    { {-1, -1}, 107},
    { {247, 250}, -1},
    { {248, 249}, -1},
    { {-1, -1}, 108},
    { {-1, -1}, 109},
    { {251, 253}, -1},
    { {-1, -1}, 110},
    { {-1, -1}, 111},
    { {-1, -1}, 112},
    { {255, 262}, -1},
    { {-1, -1}, 113},
    { {257, 261}, -1},
    { {-1, -1}, 114},
    { {259, 260}, -1},
    { {-1, -1}, 115},
    { {-1, -1}, 116},
    { {-1, -1}, 117},
    { {-1, -1}, 118},
    { {264, 267}, -1},
    { {265, 266}, -1},
    { {-1, -1}, 119},
    { {-1, -1}, 120},
    { {268, 269}, -1},
    { {-1, -1}, 121},
    { {-1, -1}, 122},
    { {-1, -1}, 123},
    { {-1, -1}, 124},
    { {-1, -1}, 125},
    { {-1, -1}, 126},
    { {275, 459}, -1},
    { {-1, -1}, 127},
    { {436, 277}, -1},
    { {278, 285}, -1},
    { {-1, -1}, 128},
    { {372, 280}, -1},
    { {281, 332}, -1},
    { {282, 291}, -1},
    { {473, 283}, -1},
    { {284, 290}, -1},
    { {-1, -1}, 129},
    { {-1, -1}, 130},
    { {287, 328}, -1},
    { {288, 388}, -1},
    { {289, 345}, -1},
    { {-1, -1}, 131},
    { {-1, -1}, 132},
    { {292, 296}, -1},
    { {293, 294}, -1},
    { {-1, -1}, 133},
    { {-1, -1}, 134},
    { {-1, -1}, 135},
    { {297, 313}, -1},
    { {-1, -1}, 136},
    { {299, 300}, -1},
    { {-1, -1}, 137},
    { {-1, -1}, 138},
    { {302, 305}, -1},
    { {303, 304}, -1},
    { {-1, -1}, 139},
    { {-1, -1}, 140},
    { {306, 308}, -1},
    { {-1, -1}, 141},
    { {-1, -1}, 142},
    { {-1, -1}, 143},
    { {310, 319}, -1},
    { {311, 312}, -1},
    { {-1, -1}, 144},
    { {-1, -1}, 145},
    { {-1, -1}, 146},
    { {315, 350}, -1},
    { {316, 325}, -1},
    { {317, 322}, -1},
    { {318, 321}, -1},
    { {-1, -1}, 147},
    { {320, 341}, -1},
    { {-1, -1}, 148},
    { {-1, -1}, 149},
    { {323, 324}, -1},
    { {-1, -1}, 150},
    { {-1, -1}, 151},
    { {326, 338}, -1},
    { {327, 336}, -1},
    { {-1, -1}, 152},
    { {465, 329}, -1},
    { {330, 355}, -1},
    { {331, 344}, -1},
    { {-1, -1}, 153},
    { {333, 347}, -1},
    { {334, 342}, -1},
    { {335, 337}, -1},
    { {-1, -1}, 154},
    { {-1, -1}, 155},
    { {-1, -1}, 156},
    { {339, 340}, -1},
    { {-1, -1}, 157},
    { {-1, -1}, 158},
    { {-1, -1}, 159},
    { {343, 346}, -1},
    { {-1, -1}, 160},
    { {-1, -1}, 161},
    { {-1, -1}, 162},
    { {-1, -1}, 163},
    { {348, 360}, -1},
    { {349, 359}, -1},
    { {-1, -1}, 164},
    { {351, 369}, -1},
    { {352, 357}, -1},
    { {353, 354}, -1},
    { {-1, -1}, 165},
    { {-1, -1}, 166},
    { {356, 366}, -1},
    { {-1, -1}, 167},
    { {358, 368}, -1},
    { {-1, -1}, 168},
    { {-1, -1}, 169},
    { {361, 367}, -1},
    { {-1, -1}, 170},
    { {363, 417}, -1},
    { {364, 449}, -1},
    { {365, 434}, -1},
    { {-1, -1}, 171},
    { {-1, -1}, 172},
    { {-1, -1}, 173},
    { {-1, -1}, 174},
    { {370, 385}, -1},
    { {371, 383}, -1},
    { {-1, -1}, 175},
    { {373, 451}, -1},
    { {374, 381}, -1},
    { {375, 376}, -1},
    { {-1, -1}, 176},
    { {-1, -1}, 177},
    { {378, 393}, -1},
    { {379, 390}, -1},
    { {380, 384}, -1},
    { {-1, -1}, 178},
    { {382, 437}, -1},
    { {-1, -1}, 179},
    { {-1, -1}, 180},
    { {-1, -1}, 181},
    { {386, 387}, -1},
    { {-1, -1}, 182},
    { {-1, -1}, 183},
    { {389, 409}, -1},
    { {-1, -1}, 184},
    { {391, 392}, -1},
    { {-1, -1}, 185},
    { {-1, -1}, 186},
    { {394, 400}, -1},
    { {395, 399}, -1},
    { {-1, -1}, 187},
    { {397, 412}, -1},
    { {398, 402}, -1},
    { {-1, -1}, 188},
    { {-1, -1}, 189},
    { {401, 411}, -1},
    { {-1, -1}, 190},
    { {-1, -1}, 191},
    { {404, 427}, -1},
    { {405, 424}, -1},
    { {406, 421}, -1},
    { {407, 408}, -1},
    { {-1, -1}, 192},
    { {-1, -1}, 193},
    { {-1, -1}, 194},
    { {-1, -1}, 195},
    { {-1, -1}, 196},
    { {413, 474}, -1},
    { {-1, -1}, 197},
    { {415, 475}, -1},
    { {416, 471}, -1},
    { {-1, -1}, 198},
    { {481, 418}, -1},
    { {419, 478}, -1},
    { {420, 435}, -1},
    { {-1, -1}, 199},
    { {422, 423}, -1},
    { {-1, -1}, 200},
    { {-1, -1}, 201},
    { {425, 438}, -1},
    { {426, 433}, -1},
    { {-1, -1}, 202},
    { {455, 428}, -1},
    { {490, 429}, -1},
    { {511, 430}, -1},
    { {431, 432}, -1},
    { {-1, -1}, 203},
    { {-1, -1}, 204},
    { {-1, -1}, 205},
    { {-1, -1}, 206},
    { {-1, -1}, 207},
    { {-1, -1}, 208},
    { {-1, -1}, 209},
    { {439, 446}, -1},
    { {-1, -1}, 210},
    { {441, 494}, -1},
    { {442, 461}, -1},
    { {443, 447}, -1},
    { {444, 445}, -1},
    { {-1, -1}, 211},
    { {-1, -1}, 212},
    { {-1, -1}, 213},
    { {448, 460}, -1},
    { {-1, -1}, 214},
    { {450, 467}, -1},
    { {-1, -1}, 215},
    { {452, 469}, -1},
    { {453, 454}, -1},
    { {-1, -1}, 216},
    { {-1, -1}, 217},
    { {456, 484}, -1},
    { {457, 458}, -1},
    { {-1, -1}, 218},
    { {-1, -1}, 219},
    { {-1, -1}, 220},
    { {-1, -1}, 221},
    { {462, 488}, -1},
    { {463, 464}, -1},
    { {-1, -1}, 222},
    { {-1, -1}, 223},
    { {466, 468}, -1},
    { {-1, -1}, 224},
    { {-1, -1}, 225},
    { {-1, -1}, 226},
    { {470, 472}, -1},
    { {-1, -1}, 227},
    { {-1, -1}, 228},
    { {-1, -1}, 229},
    { {-1, -1}, 230},
    { {-1, -1}, 231},
    { {476, 477}, -1},
    { {-1, -1}, 232},
    { {-1, -1}, 233},
    { {479, 480}, -1},
    { {-1, -1}, 234},
    { {-1, -1}, 235},
    { {482, 483}, -1},
    { {-1, -1}, 236},
    { {-1, -1}, 237},
    { {485, 487}, -1},
    { {-1, -1}, 238},
    { {-1, -1}, 239},
    { {-1, -1}, 240},
    { {489, 493}, -1},
    { {-1, -1}, 241},
    { {491, 492}, -1},
    { {-1, -1}, 242},
    { {-1, -1}, 243},
    { {-1, -1}, 244},
    { {495, 503}, -1},
    { {496, 499}, -1},
    { {497, 498}, -1},
    { {-1, -1}, 245},
    { {-1, -1}, 246},
    { {500, 501}, -1},
    { {-1, -1}, 247},
    { {-1, -1}, 248},
    { {-1, -1}, 249},
    { {504, 507}, -1},
    { {505, 506}, -1},
    { {-1, -1}, 250},
    { {-1, -1}, 251},
    { {508, 509}, -1},
    { {-1, -1}, 252},
    { {-1, -1}, 253},
    { {-1, -1}, 254},
    { {-1, -1}, 255},
    { {-1, -1}, 256},
};


/* ---------- small helpers ---------- */

static char *dup_nul(const char *s, size_t n) {
    char *p = malloc(n + 1);
    if (!p) return NULL;
    if (n) memcpy(p, s, n);
    p[n] = 0;
    return p;
}

static void free_dyn_entry(HDynamicEntry *e) {
    if (!e) return;
    free(e->name);
    free(e->value);
    e->name = e->value = NULL;
    e->name_len = e->value_len = e->size = 0;
}

static void table_clear(Hpack *h) {
    size_t i;
    for (i = 0; i < h->dynamic_count; i++) free_dyn_entry(&h->dynamic[i]);
    h->dynamic_count = 0;
    h->size = 0;
}

static void pop_oldest_one(Hpack *h) {
    HDynamicEntry *last;
    if (h->dynamic_count == 0) return;
    last = &h->dynamic[h->dynamic_count - 1];
    h->size -= last->size;
    free_dyn_entry(last);
    h->dynamic_count--;
}

static void table_evict_to(Hpack *h, size_t target) {
    while (h->dynamic_count > 0 && h->size > target)
        pop_oldest_one(h);
}

/* Insert a copy into the dynamic table. If the entry is larger than max_size,
 * RFC 7541 §4.4 requires emptying the table and not inserting the entry. */
static int table_insert_copy(Hpack *h, const char *name, size_t name_len,
                             const char *value, size_t value_len) {
    size_t esize;
    char *ncopy, *vcopy;
    if (name_len > SIZE_MAX - value_len - 32) {
        table_clear(h);
        return 0;
    }
    esize = name_len + value_len + 32;
    if (esize > h->max_size) {
        table_clear(h);
        return 0;
    }
    while (h->dynamic_count > 0 && h->size + esize > h->max_size)
        pop_oldest_one(h);

    ncopy = dup_nul(name, name_len);
    vcopy = dup_nul(value, value_len);
    if (!ncopy || !vcopy) {
        free(ncopy);
        free(vcopy);
        return -1;
    }
    if (h->dynamic_count == h->dynamic_cap) {
        size_t ncap = h->dynamic_cap ? h->dynamic_cap * 2 : 32;
        HDynamicEntry *nd;
        if (ncap < h->dynamic_cap) { free(ncopy); free(vcopy); return -1; }
        nd = realloc(h->dynamic, ncap * sizeof(*nd));
        if (!nd) { free(ncopy); free(vcopy); return -1; }
        h->dynamic = nd;
        h->dynamic_cap = ncap;
    }
    if (h->dynamic_count) {
        memmove(&h->dynamic[1], &h->dynamic[0],
                h->dynamic_count * sizeof(h->dynamic[0]));
    }
    h->dynamic[0].name = ncopy;
    h->dynamic[0].name_len = name_len;
    h->dynamic[0].value = vcopy;
    h->dynamic[0].value_len = value_len;
    h->dynamic[0].size = esize;
    h->dynamic_count++;
    h->size += esize;
    return 0;
}

void hpack_init(Hpack *h, size_t max_table_size) {
    memset(h, 0, sizeof(*h));
    h->max_allowed_size = max_table_size;
    h->max_size = max_table_size;
}

void hpack_destroy(Hpack *h) {
    if (!h) return;
    table_clear(h);
    free(h->dynamic);
    memset(h, 0, sizeof(*h));
}

void hpack_set_max_table_size(Hpack *h, size_t max_allowed_size) {
    if (!h) return;
    h->max_allowed_size = max_allowed_size;
    if (h->max_size > max_allowed_size) h->max_size = max_allowed_size;
    table_evict_to(h, h->max_size);
}

size_t hpack_table_size(const Hpack *h) { return h ? h->size : 0; }
size_t hpack_table_count(const Hpack *h) { return h ? h->dynamic_count : 0; }
size_t hpack_table_max_size(const Hpack *h) { return h ? h->max_size : 0; }

static const StaticEntry *static_at(size_t idx) {
    if (idx < 1 || idx > 61) return NULL;
    return &static_table[idx - 1];
}

static int entry_at(const Hpack *h, size_t idx,
                    const char **name, size_t *name_len,
                    const char **value, size_t *value_len) {
    const StaticEntry *se;
    if (idx >= 1 && idx <= 61) {
        se = static_at(idx);
        if (name) *name = se->name;
        if (name_len) *name_len = se->name_len;
        if (value) *value = se->value;
        if (value_len) *value_len = se->value_len;
        return 0;
    }
    if (idx >= 62) {
        size_t d = idx - 62;
        const HDynamicEntry *de;
        if (!h || d >= h->dynamic_count) return -1;
        de = &h->dynamic[d];
        if (name) *name = de->name;
        if (name_len) *name_len = de->name_len;
        if (value) *value = de->value;
        if (value_len) *value_len = de->value_len;
        return 0;
    }
    return -1;
}

static size_t find_exact(const Hpack *h, const char *name, size_t name_len,
                         const char *value, size_t value_len) {
    size_t i;
    for (i = 0; i < 61; i++) {
        const StaticEntry *se = &static_table[i];
        if (se->name_len == name_len && se->value_len == value_len &&
            memcmp(se->name, name, name_len) == 0 &&
            (value_len == 0 || memcmp(se->value, value, value_len) == 0))
            return i + 1;
    }
    if (h) {
        for (i = 0; i < h->dynamic_count; i++) {
            const HDynamicEntry *de = &h->dynamic[i];
            if (de->name_len == name_len && de->value_len == value_len &&
                memcmp(de->name, name, name_len) == 0 &&
                (value_len == 0 || memcmp(de->value, value, value_len) == 0))
                return 62 + i;
        }
    }
    return 0;
}

static size_t find_name(const Hpack *h, const char *name, size_t name_len) {
    size_t i;
    for (i = 0; i < 61; i++) {
        const StaticEntry *se = &static_table[i];
        if (se->name_len == name_len &&
            memcmp(se->name, name, name_len) == 0)
            return i + 1;
    }
    if (h) {
        for (i = 0; i < h->dynamic_count; i++) {
            const HDynamicEntry *de = &h->dynamic[i];
            if (de->name_len == name_len &&
                memcmp(de->name, name, name_len) == 0)
                return 62 + i;
        }
    }
    return 0;
}

/* ---------- integer primitives (RFC 7541 §5.1) ---------- */

int hpack_encode_int(uint8_t *out, size_t cap, uint8_t high_bits,
                     unsigned prefix_bits, size_t value) {
    size_t max_prefix, n = 1;
    if (!out || prefix_bits < 1 || prefix_bits > 8) return -1;
    max_prefix = ((size_t)1 << prefix_bits) - 1;
    if (value < max_prefix) {
        if (cap < 1) return -1;
        out[0] = (uint8_t)(high_bits | (uint8_t)value);
        return 1;
    }
    if (cap < 2) return -1;
    out[0] = (uint8_t)(high_bits | max_prefix);
    value -= max_prefix;
    while (value >= 128) {
        if (n >= cap) return -1;
        out[n++] = (uint8_t)((value % 128) + 128);
        value /= 128;
    }
    if (n >= cap) return -1;
    out[n++] = (uint8_t)value;
    return (int)n;
}

int hpack_decode_int(const uint8_t *data, size_t len, size_t *pos,
                     unsigned prefix_bits, size_t *value) {
    size_t p, result, max_prefix;
    unsigned m = 0;
    if (MF_UNLIKELY(!data || !pos || !value || prefix_bits < 1 || prefix_bits > 8))
        return -1;
    p = *pos;
    if (MF_UNLIKELY(p >= len)) return -1;
    max_prefix = ((size_t)1 << prefix_bits) - 1;
    result = data[p] & max_prefix;
    p++;
    if (MF_LIKELY(result < max_prefix)) {
        *pos = p; *value = result; return 0;
    }
    for (;;) {
        uint8_t b;
        size_t add;
        if (MF_UNLIKELY(p >= len || m > (sizeof(size_t) * 8 - 7))) return -1;
        b = data[p++];
        add = (size_t)(b & 0x7fu);
        if ((add << m) >> m != add) return -1; /* left-shift overflow */
        add <<= m;
        if (result > SIZE_MAX - add) return -1;
        result += add;
        if (!(b & 0x80u)) break;
        m += 7;
        if (m > 56) return -1; /* RFC 7541 §5.1 excessive continuation */
    }
    *pos = p;
    *value = result;
    return 0;
}

/* ---------- Huffman coding (RFC 7541 §5.2, Appendix B) ---------- */

static int huffman_decode(const uint8_t *in, size_t in_len,
                          char **out, size_t *out_len) {
    size_t cap, olen = 0, i;
    unsigned node = 0, seg_bits = 0, seg_len = 0;
    char *buf;
    if (in_len > (SIZE_MAX - 1) / 8) return -1;
    /* Shortest Huffman code is 5 bits, so 8/5 bounds max decoded bytes. */
    cap = (in_len * 8) / 5 + 1;
    buf = malloc(cap + 1);
    if (!buf) return -1;
    for (i = 0; i < in_len; i++) {
        unsigned bit_idx;
        for (bit_idx = 8; bit_idx > 0; bit_idx--) {
            unsigned bit = (in[i] >> (bit_idx - 1)) & 1u;
            int next = huff_nodes[node].next[bit];
            int sym;
            if (next < 0) { free(buf); return -1; }
            node = (unsigned)next;
            sym = huff_nodes[node].sym;
            if (sym >= 0) {
                if (sym == 256) { free(buf); return -1; } /* EOS in data */
                if (olen >= cap) { free(buf); return -1; }
                buf[olen++] = (char)(uint8_t)sym;
                node = 0;
                seg_bits = 0;
                seg_len = 0;
            } else {
                seg_bits = (seg_bits << 1) | bit;
                seg_len++;
            }
        }
    }
    /* Padding: strictly <8 bits, all ones, matching an EOS code prefix. */
    if (seg_len != 0) {
        unsigned n = 0, k;
        if (seg_len >= 8 || seg_bits != ((1u << seg_len) - 1u)) {
            free(buf);
            return -1;
        }
        for (k = 0; k < seg_len; k++) n = (unsigned)huff_nodes[n].next[1];
        if (node != n) { free(buf); return -1; }
    }
    buf[olen] = 0;
    *out = buf;
    *out_len = olen;
    return 0;
}

static size_t huffman_encoded_len(const char *s, size_t n) {
    size_t bits = 0, i;
    for (i = 0; i < n; i++) bits += huff_nbits[(unsigned char)s[i]];
    return (bits + 7) / 8;
}

static int huffman_encode_bytes(Buffer *out, const char *s, size_t n) {
    uint64_t acc = 0;
    unsigned acc_bits = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        acc = (acc << huff_nbits[c]) | huff_code[c];
        acc_bits += huff_nbits[c];
        while (acc_bits >= 8) {
            uint8_t b;
            acc_bits -= 8;
            b = (uint8_t)((acc >> acc_bits) & 0xffu);
            if (buffer_append(out, &b, 1)) return -1;
        }
    }
    if (acc_bits) {
        uint8_t b = (uint8_t)(((acc << (8 - acc_bits)) |
                              ((1u << (8 - acc_bits)) - 1u)) & 0xffu);
        if (buffer_append(out, &b, 1)) return -1;
    }
    return 0;
}

int hpack_encode_str_nbits(Buffer *out, uint8_t high_bits, unsigned nbits,
                           const char *s, size_t n, int use_huffman) {
    uint8_t hdr[16];
    uint8_t hb = high_bits;
    size_t enc_len;
    int hl;
    if (!out || (!s && n) || nbits < 2 || nbits > 8) return -1;
    if (!s) n = 0;
    if (use_huffman) {
        size_t hlen = huffman_encoded_len(s, n);
        if (hlen < n) {
            hb |= (uint8_t)(1u << (nbits - 1));
            hl = hpack_encode_int(hdr, sizeof(hdr), hb, nbits - 1, hlen);
            if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
            return huffman_encode_bytes(out, s, n);
        }
    }
    enc_len = n;
    hl = hpack_encode_int(hdr, sizeof(hdr), hb, nbits - 1, enc_len);
    if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
    return n ? buffer_append(out, s, n) : 0;
}

int hpack_decode_str_nbits(const uint8_t *data, size_t len, size_t *pos,
                           unsigned nbits, char **out, size_t *out_len,
                           size_t max_bytes) {
    size_t p, n;
    int huff;
    char *buf;
    if (!data || !pos || !out || !out_len || nbits < 2 || nbits > 8 ||
        *pos >= len) return -1;
    p = *pos;
    huff = (data[p] >> (nbits - 1)) & 1u;
    if (hpack_decode_int(data, len, &p, nbits - 1, &n)) return -1;
    if (n > len - p) return -1;
    if (max_bytes && !huff && n > max_bytes) return -1;
    if (max_bytes && huff && (n * 8) / 5 > max_bytes) return -1;
    if (huff) {
        if (huffman_decode(data + p, n, &buf, out_len)) return -1;
        if (max_bytes && *out_len > max_bytes) { free(buf); return -1; }
    } else {
        buf = dup_nul((const char *)data + p, n);
        if (!buf) return -1;
        *out_len = n;
    }
    *out = buf;
    *pos = p + n;
    return 0;
}

int hpack_encode_str(Buffer *out, const char *s, size_t n, int use_huffman) {
    return hpack_encode_str_nbits(out, 0, 8, s, n, use_huffman);
}

int hpack_decode_str(const uint8_t *data, size_t len, size_t *pos,
                     char **out, size_t *out_len, size_t max_bytes) {
    return hpack_decode_str_nbits(data, len, pos, 8, out, out_len, max_bytes);
}

int hpack_encode_table_size(Buffer *out, size_t new_size) {
    uint8_t hdr[16];
    int hl = hpack_encode_int(hdr, sizeof(hdr), 0x20u, 5, new_size);
    if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
    return 0;
}

/* ---------- encoder (RFC 7541 §6.2, §6.3) ---------- */

int hpack_encode(Buffer *out, Hpack *h, const HpackField *fields,
                 size_t count, int use_huffman) {
    size_t i;
    uint8_t hdr[16];
    int hl;
    for (i = 0; i < count; i++) {
        const HpackField *f = &fields[i];
        const char *name = f->name ? f->name : "";
        const char *value = f->value ? f->value : "";
        size_t name_len = f->name ? f->name_len : 0;
        size_t value_len = f->value ? f->value_len : 0;
        size_t name_idx;
        if (!f->no_index) {
            size_t exact = find_exact(h, name, name_len, value, value_len);
            if (exact) {
                hl = hpack_encode_int(hdr, sizeof(hdr), 0x80u, 7, exact);
                if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
                continue;
            }
        }
        name_idx = find_name(h, name, name_len);
        if (f->no_index) {
            hl = hpack_encode_int(hdr, sizeof(hdr), 0x10u, 4, name_idx);
            if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
            if (!name_idx && hpack_encode_str(out, name, name_len, use_huffman))
                return -1;
            if (hpack_encode_str(out, value, value_len, use_huffman)) return -1;
        } else {
            size_t esize = name_len + value_len + 32;
            int add = esize <= h->max_size;
            hl = hpack_encode_int(hdr, sizeof(hdr), add ? 0x40u : 0x00u,
                                  add ? 6u : 4u, name_idx);
            if (hl < 0 || buffer_append(out, hdr, (size_t)hl)) return -1;
            if (!name_idx && hpack_encode_str(out, name, name_len, use_huffman))
                return -1;
            if (hpack_encode_str(out, value, value_len, use_huffman)) return -1;
            if (add && table_insert_copy(h, name, name_len, value, value_len))
                return -1;
        }
    }
    return 0;
}

/* ---------- decoder (RFC 7541 §6) ---------- */

void hpack_headers_free(HHeader *hdrs, size_t count) {
    size_t i;
    if (!hdrs) return;
    for (i = 0; i < count; i++) {
        free(hdrs[i].name);
        free(hdrs[i].value);
        hdrs[i].name = hdrs[i].value = NULL;
        hdrs[i].name_len = hdrs[i].value_len = 0;
    }
}

/* Takes ownership of name/value on success; frees on failure. */
static int push_owned(HHeader *out, size_t outcap, size_t *count,
                      size_t *list_bytes, size_t max_list_size,
                      char *name, size_t name_len,
                      char *value, size_t value_len) {
    size_t add = name_len + value_len + 32;
    if (MF_UNLIKELY(*count >= outcap ||
        (max_list_size &&
         (add > max_list_size || *list_bytes > max_list_size - add)))) {
        free(name);
        free(value);
        return -1;
    }
    out[*count].name = name;
    out[*count].name_len = name_len;
    out[*count].value = value;
    out[*count].value_len = value_len;
    (*count)++;
    *list_bytes += add;
    return 0;
}

int hpack_decode(Hpack *h, const uint8_t *data, size_t len,
                 HHeader *out, size_t outcap, size_t *outcount,
                 size_t max_list_size) {
    size_t pos = 0, count = 0, list_bytes = 0;
    int seen_header = 0;
    if (MF_UNLIKELY(!h || !data || !out || !outcount)) return -1;
    *outcount = 0;
    while (MF_LIKELY(pos < len)) {
        uint8_t b = data[pos];
        if (b & 0x80u) {
            size_t idx;
            const char *n, *v;
            size_t nl, vl;
            char *nc, *vc;
            if (hpack_decode_int(data, len, &pos, 7, &idx)) goto fail;
            if (entry_at(h, idx, &n, &nl, &v, &vl)) goto fail;
            nc = dup_nul(n, nl);
            vc = dup_nul(v, vl);
            if (!nc || !vc) { free(nc); free(vc); goto fail; }
            if (push_owned(out, outcap, &count, &list_bytes, max_list_size,
                           nc, nl, vc, vl)) goto fail;
            seen_header = 1;
        } else if ((b & 0xC0u) == 0x40u) {
            size_t nidx, nl = 0, vl = 0;
            char *nm = NULL, *vlbuf = NULL;
            if (hpack_decode_int(data, len, &pos, 6, &nidx)) goto fail;
            if (nidx == 0) {
                if (hpack_decode_str(data, len, &pos, &nm, &nl, max_list_size))
                    goto fail;
            } else {
                const char *nn;
                size_t nnl;
                if (entry_at(h, nidx, &nn, &nnl, NULL, NULL)) goto fail;
                nl = nnl;
                nm = dup_nul(nn, nnl);
                if (!nm) goto fail;
            }
            if (hpack_decode_str(data, len, &pos, &vlbuf, &vl, max_list_size)) {
                free(nm);
                goto fail;
            }
            if (table_insert_copy(h, nm, nl, vlbuf, vl)) {
                free(nm); free(vlbuf);
                goto fail;
            }
            if (push_owned(out, outcap, &count, &list_bytes, max_list_size,
                           nm, nl, vlbuf, vl)) goto fail;
            seen_header = 1;
        } else if ((b & 0xE0u) == 0x20u) {
            size_t new_size;
            if (seen_header) goto fail; /* size update only before headers */
            if (hpack_decode_int(data, len, &pos, 5, &new_size)) goto fail;
            if (new_size > h->max_allowed_size) goto fail;
            h->max_size = new_size;
            table_evict_to(h, h->max_size);
        } else {
            /* Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx). */
            size_t nidx, nl = 0, vl = 0;
            char *nm = NULL, *vlbuf = NULL;
            if (hpack_decode_int(data, len, &pos, 4, &nidx)) goto fail;
            if (nidx == 0) {
                if (hpack_decode_str(data, len, &pos, &nm, &nl, max_list_size))
                    goto fail;
            } else {
                const char *nn;
                size_t nnl;
                if (entry_at(h, nidx, &nn, &nnl, NULL, NULL)) goto fail;
                nl = nnl;
                nm = dup_nul(nn, nnl);
                if (!nm) goto fail;
            }
            if (hpack_decode_str(data, len, &pos, &vlbuf, &vl, max_list_size)) {
                free(nm);
                goto fail;
            }
            if (push_owned(out, outcap, &count, &list_bytes, max_list_size,
                           nm, nl, vlbuf, vl)) goto fail;
            seen_header = 1;
        }
    }
    *outcount = count;
    return 0;

fail:
    hpack_headers_free(out, count);
    *outcount = 0;
    return -1;
}

/* ---------- RFC 9113 request header field validation ---------- */

static int is_token_char(unsigned char c) {
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= '0' && c <= '9') return 1;
    return c && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static int field_name_ok(const char *s, size_t n, int pseudo) {
    size_t i, start = pseudo ? 1 : 0;
    if (!s || n <= start) return 0;
    for (i = start; i < n; i++)
        if (!is_token_char((unsigned char)s[i])) return 0;
    return 1;
}

static int value_has_bad_octets(const char *s, size_t n) {
    size_t i;
    if (n && (s[0] == ' ' || s[0] == '\t' || s[n - 1] == ' ' || s[n - 1] == '\t'))
        return 1;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0 || c == '\r' || c == '\n') return 1;
    }
    return 0;
}

static int slice_text_eq(const char *s, size_t n, const char *lit) {
    size_t l = strlen(lit);
    return n == l && memcmp(s, lit, l) == 0;
}

int hpack_validate_request(const HHeader *hdrs, size_t count,
                           int extended_connect) {
    size_t i;
    int seen_regular = 0;
    int has_method = 0, has_scheme = 0, has_path = 0, has_auth = 0, has_proto = 0;
    const char *method_val = NULL;
    size_t method_len = 0;
    if (!hdrs && count) return -1;
    for (i = 0; i < count; i++) {
        const char *n = hdrs[i].name;
        size_t nl = hdrs[i].name_len;
        const char *v = hdrs[i].value ? hdrs[i].value : "";
        size_t vl = hdrs[i].value ? hdrs[i].value_len : 0;
        if (!n) return -1;
        if (nl && n[0] == ':') {
            if (seen_regular) return -1; /* pseudo after regular */
            if (!field_name_ok(n, nl, 1) || value_has_bad_octets(v, vl))
                return -1;
            if (slice_text_eq(n, nl, ":method")) {
                if (has_method++) return -1;
                method_val = v; method_len = vl;
            } else if (slice_text_eq(n, nl, ":scheme")) {
                if (has_scheme++) return -1;
            } else if (slice_text_eq(n, nl, ":path")) {
                if (has_path++) return -1;
            } else if (slice_text_eq(n, nl, ":authority")) {
                if (has_auth++) return -1;
            } else if (slice_text_eq(n, nl, ":protocol")) {
                if (has_proto++ || !extended_connect) return -1;
            } else {
                return -1; /* unknown pseudo-header (incl. :status) */
            }
        } else {
            size_t j;
            seen_regular = 1;
            if (!field_name_ok(n, nl, 0) || value_has_bad_octets(v, vl))
                return -1;
            for (j = 0; j < nl; j++)
                if (n[j] >= 'A' && n[j] <= 'Z') return -1;
            if (slice_text_eq(n, nl, "connection") ||
                slice_text_eq(n, nl, "keep-alive") ||
                slice_text_eq(n, nl, "proxy-connection") ||
                slice_text_eq(n, nl, "transfer-encoding") ||
                slice_text_eq(n, nl, "upgrade"))
                return -1;
            if (slice_text_eq(n, nl, "te")) {
                if (vl != 8 || memcmp(v, "trailers", 8) != 0) {
                    /* Allow case-insensitive "trailers". */
                    size_t k, ok = 1;
                    static const char tr[9] = "trailers";
                    for (k = 0; k < 8; k++) {
                        char c = v[k];
                        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                        if (c != tr[k]) { ok = 0; break; }
                    }
                    if (!ok) return -1;
                }
            }
        }
    }
    if (!has_method || !method_val || method_len == 0) return -1;
    if (has_proto) {
        /* RFC 8441 §4: Extended CONNECT requires method CONNECT plus
         * :protocol, :scheme, :path and :authority. */
        if (!slice_text_eq(method_val, method_len, "CONNECT") ||
            !has_scheme || !has_path || !has_auth)
            return -1;
    } else if (!slice_text_eq(method_val, method_len, "CONNECT")) {
        if (!has_scheme || !has_path) return -1;
    }
    return 0;
}
