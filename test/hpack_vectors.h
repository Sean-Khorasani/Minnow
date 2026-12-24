/* RFC 7541 Appendix C test vectors (verbatim from rfc-editor.org RFC 7541;
 * wrapped lines rejoined and entry-size sums verified). */
#ifndef MF_HPACK_VECTORS_H
#define MF_HPACK_VECTORS_H
typedef struct {
    const char *id;
    const unsigned char *wire;
    unsigned wire_len;
    const char *const (*headers)[2];
    unsigned header_count;
    const char *const (*table)[2];
    unsigned table_count;
    unsigned table_size;
} HpackVector;
static const unsigned char vec_C_2_1_wire[] = {
    0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79,
    0x0d, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x68, 0x65, 0x61, 0x64,
    0x65, 0x72
};
static const char *const vec_C_2_1_hdrs[][2] = {
    {"custom-key", "custom-header"},
};
static const char *const vec_C_2_1_tab[][2] = {
    {"custom-key", "custom-header"},
};

static const unsigned char vec_C_2_2_wire[] = {
    0x04, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2f, 0x70, 0x61,
    0x74, 0x68
};
static const char *const vec_C_2_2_hdrs[][2] = {
    {":path", "/sample/path"},
};

static const unsigned char vec_C_2_3_wire[] = {
    0x10, 0x08, 0x70, 0x61, 0x73, 0x73, 0x77, 0x6f, 0x72, 0x64, 0x06, 0x73,
    0x65, 0x63, 0x72, 0x65, 0x74
};
static const char *const vec_C_2_3_hdrs[][2] = {
    {"password", "secret"},
};

static const unsigned char vec_C_2_4_wire[] = {
    0x82
};
static const char *const vec_C_2_4_hdrs[][2] = {
    {":method", "GET"},
};

static const unsigned char vec_C_3_1_wire[] = {
    0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d
};
static const char *const vec_C_3_1_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "http"},
    {":path", "/"},
    {":authority", "www.example.com"},
};
static const char *const vec_C_3_1_tab[][2] = {
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_3_2_wire[] = {
    0x82, 0x86, 0x84, 0xbe, 0x58, 0x08, 0x6e, 0x6f, 0x2d, 0x63, 0x61, 0x63,
    0x68, 0x65
};
static const char *const vec_C_3_2_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "http"},
    {":path", "/"},
    {":authority", "www.example.com"},
    {"cache-control", "no-cache"},
};
static const char *const vec_C_3_2_tab[][2] = {
    {"cache-control", "no-cache"},
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_3_3_wire[] = {
    0x82, 0x87, 0x85, 0xbf, 0x40, 0x0a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d,
    0x2d, 0x6b, 0x65, 0x79, 0x0c, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d,
    0x76, 0x61, 0x6c, 0x75, 0x65
};
static const char *const vec_C_3_3_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "https"},
    {":path", "/index.html"},
    {":authority", "www.example.com"},
    {"custom-key", "custom-value"},
};
static const char *const vec_C_3_3_tab[][2] = {
    {"custom-key", "custom-value"},
    {"cache-control", "no-cache"},
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_4_1_wire[] = {
    0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b,
    0xa0, 0xab, 0x90, 0xf4, 0xff
};
static const char *const vec_C_4_1_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "http"},
    {":path", "/"},
    {":authority", "www.example.com"},
};
static const char *const vec_C_4_1_tab[][2] = {
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_4_2_wire[] = {
    0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf
};
static const char *const vec_C_4_2_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "http"},
    {":path", "/"},
    {":authority", "www.example.com"},
    {"cache-control", "no-cache"},
};
static const char *const vec_C_4_2_tab[][2] = {
    {"cache-control", "no-cache"},
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_4_3_wire[] = {
    0x82, 0x87, 0x85, 0xbf, 0x40, 0x88, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9,
    0x7d, 0x7f, 0x89, 0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf
};
static const char *const vec_C_4_3_hdrs[][2] = {
    {":method", "GET"},
    {":scheme", "https"},
    {":path", "/index.html"},
    {":authority", "www.example.com"},
    {"custom-key", "custom-value"},
};
static const char *const vec_C_4_3_tab[][2] = {
    {"custom-key", "custom-value"},
    {"cache-control", "no-cache"},
    {":authority", "www.example.com"},
};

static const unsigned char vec_C_5_1_wire[] = {
    0x48, 0x03, 0x33, 0x30, 0x32, 0x58, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61,
    0x74, 0x65, 0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20,
    0x4f, 0x63, 0x74, 0x20, 0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a,
    0x31, 0x33, 0x3a, 0x32, 0x31, 0x20, 0x47, 0x4d, 0x54, 0x6e, 0x17, 0x68,
    0x74, 0x74, 0x70, 0x73, 0x3a, 0x2f, 0x2f, 0x77, 0x77, 0x77, 0x2e, 0x65,
    0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d
};
static const char *const vec_C_5_1_hdrs[][2] = {
    {":status", "302"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"location", "https://www.example.com"},
};
static const char *const vec_C_5_1_tab[][2] = {
    {"location", "https://www.example.com"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"cache-control", "private"},
    {":status", "302"},
};

static const unsigned char vec_C_5_2_wire[] = {
    0x48, 0x03, 0x33, 0x30, 0x37, 0xc1, 0xc0, 0xbf
};
static const char *const vec_C_5_2_hdrs[][2] = {
    {":status", "307"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"location", "https://www.example.com"},
};
static const char *const vec_C_5_2_tab[][2] = {
    {":status", "307"},
    {"location", "https://www.example.com"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"cache-control", "private"},
};

static const unsigned char vec_C_5_3_wire[] = {
    0x88, 0xc1, 0x61, 0x1d, 0x4d, 0x6f, 0x6e, 0x2c, 0x20, 0x32, 0x31, 0x20,
    0x4f, 0x63, 0x74, 0x20, 0x32, 0x30, 0x31, 0x33, 0x20, 0x32, 0x30, 0x3a,
    0x31, 0x33, 0x3a, 0x32, 0x32, 0x20, 0x47, 0x4d, 0x54, 0xc0, 0x5a, 0x04,
    0x67, 0x7a, 0x69, 0x70, 0x77, 0x38, 0x66, 0x6f, 0x6f, 0x3d, 0x41, 0x53,
    0x44, 0x4a, 0x4b, 0x48, 0x51, 0x4b, 0x42, 0x5a, 0x58, 0x4f, 0x51, 0x57,
    0x45, 0x4f, 0x50, 0x49, 0x55, 0x41, 0x58, 0x51, 0x57, 0x45, 0x4f, 0x49,
    0x55, 0x3b, 0x20, 0x6d, 0x61, 0x78, 0x2d, 0x61, 0x67, 0x65, 0x3d, 0x33,
    0x36, 0x30, 0x30, 0x3b, 0x20, 0x76, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e,
    0x3d, 0x31
};
static const char *const vec_C_5_3_hdrs[][2] = {
    {":status", "200"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
    {"location", "https://www.example.com"},
    {"content-encoding", "gzip"},
    {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
};
static const char *const vec_C_5_3_tab[][2] = {
    {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
    {"content-encoding", "gzip"},
    {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
};

static const unsigned char vec_C_6_1_wire[] = {
    0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a, 0x4b, 0x61,
    0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44, 0xa8, 0x20, 0x05,
    0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x82, 0xa6, 0x2d, 0x1b, 0xff, 0x6e,
    0x91, 0x9d, 0x29, 0xad, 0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8,
    0xe9, 0xae, 0x82, 0xae, 0x43, 0xd3
};
static const char *const vec_C_6_1_hdrs[][2] = {
    {":status", "302"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"location", "https://www.example.com"},
};
static const char *const vec_C_6_1_tab[][2] = {
    {"location", "https://www.example.com"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"cache-control", "private"},
    {":status", "302"},
};

static const unsigned char vec_C_6_2_wire[] = {
    0x48, 0x83, 0x64, 0x0e, 0xff, 0xc1, 0xc0, 0xbf
};
static const char *const vec_C_6_2_hdrs[][2] = {
    {":status", "307"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"location", "https://www.example.com"},
};
static const char *const vec_C_6_2_tab[][2] = {
    {":status", "307"},
    {"location", "https://www.example.com"},
    {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
    {"cache-control", "private"},
};

static const unsigned char vec_C_6_3_wire[] = {
    0x88, 0xc1, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4, 0x44,
    0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0, 0x84, 0xa6, 0x2d,
    0x1b, 0xff, 0xc0, 0x5a, 0x83, 0x9b, 0xd9, 0xab, 0x77, 0xad, 0x94, 0xe7,
    0x82, 0x1d, 0xd7, 0xf2, 0xe6, 0xc7, 0xb3, 0x35, 0xdf, 0xdf, 0xcd, 0x5b,
    0x39, 0x60, 0xd5, 0xaf, 0x27, 0x08, 0x7f, 0x36, 0x72, 0xc1, 0xab, 0x27,
    0x0f, 0xb5, 0x29, 0x1f, 0x95, 0x87, 0x31, 0x60, 0x65, 0xc0, 0x03, 0xed,
    0x4e, 0xe5, 0xb1, 0x06, 0x3d, 0x50, 0x07
};
static const char *const vec_C_6_3_hdrs[][2] = {
    {":status", "200"},
    {"cache-control", "private"},
    {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
    {"location", "https://www.example.com"},
    {"content-encoding", "gzip"},
    {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
};
static const char *const vec_C_6_3_tab[][2] = {
    {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"},
    {"content-encoding", "gzip"},
    {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
};

static const HpackVector hp_vectors[] = {
    { "C.2.1", vec_C_2_1_wire, sizeof(vec_C_2_1_wire),
      (const char *const (*)[2])vec_C_2_1_hdrs, 1,
      (const char *const (*)[2])vec_C_2_1_tab, 1, 55 },
    { "C.2.2", vec_C_2_2_wire, sizeof(vec_C_2_2_wire),
      (const char *const (*)[2])vec_C_2_2_hdrs, 1,
      (const char *const (*)[2])0, 0, 0 },
    { "C.2.3", vec_C_2_3_wire, sizeof(vec_C_2_3_wire),
      (const char *const (*)[2])vec_C_2_3_hdrs, 1,
      (const char *const (*)[2])0, 0, 0 },
    { "C.2.4", vec_C_2_4_wire, sizeof(vec_C_2_4_wire),
      (const char *const (*)[2])vec_C_2_4_hdrs, 1,
      (const char *const (*)[2])0, 0, 0 },
    { "C.3.1", vec_C_3_1_wire, sizeof(vec_C_3_1_wire),
      (const char *const (*)[2])vec_C_3_1_hdrs, 4,
      (const char *const (*)[2])vec_C_3_1_tab, 1, 57 },
    { "C.3.2", vec_C_3_2_wire, sizeof(vec_C_3_2_wire),
      (const char *const (*)[2])vec_C_3_2_hdrs, 5,
      (const char *const (*)[2])vec_C_3_2_tab, 2, 110 },
    { "C.3.3", vec_C_3_3_wire, sizeof(vec_C_3_3_wire),
      (const char *const (*)[2])vec_C_3_3_hdrs, 5,
      (const char *const (*)[2])vec_C_3_3_tab, 3, 164 },
    { "C.4.1", vec_C_4_1_wire, sizeof(vec_C_4_1_wire),
      (const char *const (*)[2])vec_C_4_1_hdrs, 4,
      (const char *const (*)[2])vec_C_4_1_tab, 1, 57 },
    { "C.4.2", vec_C_4_2_wire, sizeof(vec_C_4_2_wire),
      (const char *const (*)[2])vec_C_4_2_hdrs, 5,
      (const char *const (*)[2])vec_C_4_2_tab, 2, 110 },
    { "C.4.3", vec_C_4_3_wire, sizeof(vec_C_4_3_wire),
      (const char *const (*)[2])vec_C_4_3_hdrs, 5,
      (const char *const (*)[2])vec_C_4_3_tab, 3, 164 },
    { "C.5.1", vec_C_5_1_wire, sizeof(vec_C_5_1_wire),
      (const char *const (*)[2])vec_C_5_1_hdrs, 4,
      (const char *const (*)[2])vec_C_5_1_tab, 4, 222 },
    { "C.5.2", vec_C_5_2_wire, sizeof(vec_C_5_2_wire),
      (const char *const (*)[2])vec_C_5_2_hdrs, 4,
      (const char *const (*)[2])vec_C_5_2_tab, 4, 222 },
    { "C.5.3", vec_C_5_3_wire, sizeof(vec_C_5_3_wire),
      (const char *const (*)[2])vec_C_5_3_hdrs, 6,
      (const char *const (*)[2])vec_C_5_3_tab, 3, 215 },
    { "C.6.1", vec_C_6_1_wire, sizeof(vec_C_6_1_wire),
      (const char *const (*)[2])vec_C_6_1_hdrs, 4,
      (const char *const (*)[2])vec_C_6_1_tab, 4, 222 },
    { "C.6.2", vec_C_6_2_wire, sizeof(vec_C_6_2_wire),
      (const char *const (*)[2])vec_C_6_2_hdrs, 4,
      (const char *const (*)[2])vec_C_6_2_tab, 4, 222 },
    { "C.6.3", vec_C_6_3_wire, sizeof(vec_C_6_3_wire),
      (const char *const (*)[2])vec_C_6_3_hdrs, 6,
      (const char *const (*)[2])vec_C_6_3_tab, 3, 215 },
};
static const unsigned hp_vector_count = sizeof(hp_vectors) / sizeof(hp_vectors[0]);
#endif
