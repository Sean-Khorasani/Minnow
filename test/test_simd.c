/* SIMD helper tests: CPU feature detection, plain-run scan and header end
 * dispatcher must match scalar reference implementations on all edge cases. */
#include "http.h"
#include "simd.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;
static void check(int cond, const char *name) {
    if (cond) printf("UNIT-PASS %s\n", name);
    else { printf("UNIT-FAIL %s\n", name); failures++; }
}

static size_t oracle_plain(const char *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c <= 0x20 || c == 0x7f || c == '%' || c == '/' || c == '\\')
            return i;
    }
    return n;
}

static uint32_t rng_state = 0x12345678u;
static uint32_t rng_next(void) {
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    rng_state = x;
    return x;
}

int main(void) {
    uint32_t f = mf_cpu_features();
    int ok = 1;
    size_t i, n;
    char buf[512];

    /* Feature flags: on x86-64 SSE2 is mandatory; AVX flags only set when
     * OS XCR0 state allows them (bit sanity, no crash). */
#if defined(__x86_64__)
    if (!(f & MF_CPU_SSE2)) ok = 0;
#else
    (void)f;
#endif
    if (f & MF_CPU_AVX2) { /* AVX2 implies SSE2 */ if (!(f & MF_CPU_SSE2)) ok = 0; }
    if (f & MF_CPU_AVX512) { if (!(f & MF_CPU_AVX2)) ok = 0; }
    printf("SIMD features=0x%x\n", f);
    check(ok, "cpu-features-detected");

    /* Plain scan: all lengths 0..160 with special byte at every position and
     * random payloads. */
    ok = 1;
    for (n = 0; n <= 160; n++) {
        for (i = 0; i < n; i++) buf[i] = (char)('a' + (int)((i * 13) % 26));
        if (mf_scan_plain(buf, n) != n) ok = 0;
        for (i = 0; i < n; i++) {
            static const char specials[] = "%=/\\";
            unsigned k;
            for (k = 0; k < 5; k++) {
                char saved = buf[i];
                if (k < 4) buf[i] = specials[k];
                else buf[i] = (char)(k == 0 ? 0 : (k % 2 ? 0x1f : 0x7f));
                if (mf_scan_plain(buf, n) != oracle_plain(buf, n)) ok = 0;
                if (mf_scan_plain(buf, n) != i && k == 0) { /* '=' is plain */ }
                buf[i] = saved;
            }
        }
    }
    for (n = 0; n < 300; n++) {
        size_t len = n;
        for (i = 0; i < len; i++) buf[i] = (char)(0x21 + (rng_next() % 90));
        if (mf_scan_plain(buf, len) != oracle_plain(buf, len)) ok = 0;
    }
    check(ok, "scan-plain-boundaries");

    /* Header end: compare dispatcher with scalar C reference on random data
     * with CRLFCRLF inserted at every offset class. */
    ok = 1;
    for (n = 0; n < 260; n++) {
        size_t pos;
        for (i = 0; i < n; i++) {
            unsigned char c = (unsigned char)(rng_next() % 255 + 1);
            if (c == 0x0d || c == 0x0a) c = 'x';
            buf[i] = (char)c;
        }
        if (mf_header_end(buf, n) != mf_header_end_c(buf, n)) ok = 0;
        for (pos = 0; pos + 4 <= n; pos++) {
            memcpy(buf + pos, "\r\n\r\n", 4);
            if (mf_header_end(buf, n) != mf_header_end_c(buf, n)) ok = 0;
            if (mf_header_end(buf, n) != (ptrdiff_t)(pos + 4)) ok = 0;
            buf[pos] = 'x'; buf[pos + 1] = 'x';
            buf[pos + 2] = 'x'; buf[pos + 3] = 'x';
        }
    }
    {
        const char req[] = "GET / HTTP/1.1\r\nHost: a\r\n\r\nbody";
        if (mf_header_end(req, sizeof(req) - 1) !=
            (ptrdiff_t)(sizeof(req) - 1 - 4)) ok = 0;
        if (mf_header_end("abc", 3) != -1) ok = 0;
        if (mf_header_end("\r\n\r\n", 4) != 4) ok = 0;
    }
    check(ok, "header-end-dispatcher");

    /* URL decode: SIMD plain-run path must preserve percent decoding, dot
     * rejection, query split and capacity checks. */
    ok = 1;
    {
        char out[256];
        Slice t, q;
        const char *p = "/alpha/beta/gamma.html";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 0 ||
            strcmp(out, p) != 0 || q.n != 0) ok = 0;
        p = "/a%2Fb/c";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 0 ||
            strcmp(out, "/a/b/c") != 0) ok = 0;
        p = "/a%2Fb/%2e%2e/c";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 403) ok = 0;
        p = "/a/../b";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 403) ok = 0;
        p = "/a/%2e%2e/b";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 403) ok = 0;
        p = "/hello%20world?x=1&y=2";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 0 ||
            strcmp(out, "/hello world") != 0 ||
            q.n != 7 || memcmp(q.p, "x=1&y=2", 7) != 0) ok = 0;
        p = "/bad%2";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 400) ok = 0;
        p = "/bad\\path";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 400) ok = 0;
        p = "/a%00b";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, sizeof(out), &q) != 400) ok = 0;
        p = "/abcdefghijklmnopqrstuvwxyz0123456789/ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        t.p = p; t.n = strlen(p);
        if (http_decode_path(t, out, 16, &q) != 414) ok = 0;
        if (http_decode_path(t, out, strlen(p) + 1, &q) != 0 ||
            strcmp(out, p) != 0) ok = 0;
        /* Special character exactly at SIMD vector boundaries. */
        for (n = 1; n <= 130; n++) {
            char in[140];
            in[0] = '/';
            for (i = 1; i < n; i++) in[i] = 'a';
            in[n] = 0;
            t.p = in; t.n = n;
            if (http_decode_path(t, out, sizeof(out), &q) != 0 ||
                strcmp(out, in) != 0) ok = 0;
            if (n >= 2) {
                in[n - 1] = '%';
                in[n] = 0;
                t.n = n;
                if (http_decode_path(t, out, sizeof(out), &q) != 400) ok = 0;
            }
        }
    }
    check(ok, "url-decode-simd-path");
    return failures ? 1 : 0;
}
