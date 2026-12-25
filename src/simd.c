#include "simd.h"

#include <stdint.h>
#include <string.h>

#if defined(__x86_64__) || defined(__i386__) || defined(_M_X64)
#define MF_X86_SIMD 1
#include <cpuid.h>
#include <immintrin.h>
#endif

#if defined(MF_X86_SIMD) && (defined(__GNUC__) || defined(__clang__))
#define MF_TARGET(x) __attribute__((target(x)))
#else
#define MF_TARGET(x)
#endif

static uint32_t g_cpu_features;
static int g_cpu_features_state;

#if defined(MF_X86_SIMD)

static uint64_t simd_xgetbv0(void) {
    uint32_t lo, hi;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0"
                     : "=a"(lo), "=d"(hi)
                     : "c"(0));
    return ((uint64_t)hi << 32) | lo;
}

static uint32_t simd_detect_features(void) {
    unsigned a, b, c, d;
    uint32_t features = 0;
    unsigned max_leaf = __get_cpuid_max(0, NULL);
    if (__get_cpuid(1, &a, &b, &c, &d)) {
        if (d & (1u << 26)) features |= MF_CPU_SSE2;
        if (max_leaf >= 7) {
            unsigned a7, b7, c7, d7;
            uint64_t xcr0 = 0;
            int osxsave = (c & (1u << 27)) != 0;
            int avx = (c & (1u << 28)) != 0;
            if (osxsave) xcr0 = simd_xgetbv0();
            if (__get_cpuid_count(7, 0, &a7, &b7, &c7, &d7)) {
                if (avx && osxsave && (xcr0 & 0x6) == 0x6 &&
                    (b7 & (1u << 5)))
                    features |= MF_CPU_AVX2;
                if (avx && osxsave && (xcr0 & 0xE6) == 0xE6 &&
                    (b7 & (1u << 16)) && (b7 & (1u << 30)))
                    features |= MF_CPU_AVX512;
            }
        }
    }
    return features;
}

uint32_t mf_cpu_features(void) {
    uint32_t f = __atomic_load_n(&g_cpu_features_state, __ATOMIC_ACQUIRE);
    if (!f) {
        g_cpu_features = simd_detect_features();
        __atomic_store_n(&g_cpu_features_state, 1, __ATOMIC_RELEASE);
        f = 1;
    }
    (void)f;
    return __atomic_load_n(&g_cpu_features, __ATOMIC_RELAXED);
}

/* --- URL plain-run scan -------------------------------------------------- */

static size_t scan_plain_scalar(const unsigned char *p, size_t n) {
    size_t i = 0;
    for (; i < n; i++) {
        unsigned char ch = p[i];
        if (ch <= 0x20 || ch == 0x7f || ch == '%' || ch == '/' || ch == '\\')
            return i;
    }
    return n;
}

MF_TARGET("sse2")
static size_t scan_plain_sse2(const unsigned char *p, size_t n) {
    size_t i = 0;
    const __m128i lim = _mm_set1_epi8(0x20);
    const __m128i pct = _mm_set1_epi8('%');
    const __m128i slash = _mm_set1_epi8('/');
    const __m128i bslash = _mm_set1_epi8('\\');
    const __m128i del = _mm_set1_epi8(0x7f);
    for (; i + 16 <= n; i += 16) {
        __m128i x = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        __m128i m = _mm_cmpeq_epi8(_mm_min_epu8(x, lim), x);
        m = _mm_or_si128(m, _mm_cmpeq_epi8(x, pct));
        m = _mm_or_si128(m, _mm_cmpeq_epi8(x, slash));
        m = _mm_or_si128(m, _mm_cmpeq_epi8(x, bslash));
        m = _mm_or_si128(m, _mm_cmpeq_epi8(x, del));
        {
            unsigned mask = (unsigned)_mm_movemask_epi8(m);
            if (mask) return i + (size_t)__builtin_ctz(mask);
        }
    }
    return i + scan_plain_scalar(p + i, n - i);
}

MF_TARGET("avx2")
static size_t scan_plain_avx2(const unsigned char *p, size_t n) {
    size_t i = 0;
    const __m256i lim = _mm256_set1_epi8(0x20);
    const __m256i pct = _mm256_set1_epi8('%');
    const __m256i slash = _mm256_set1_epi8('/');
    const __m256i bslash = _mm256_set1_epi8('\\');
    const __m256i del = _mm256_set1_epi8(0x7f);
    for (; i + 32 <= n; i += 32) {
        __m256i x = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        __m256i m = _mm256_cmpeq_epi8(_mm256_min_epu8(x, lim), x);
        m = _mm256_or_si256(m, _mm256_cmpeq_epi8(x, pct));
        m = _mm256_or_si256(m, _mm256_cmpeq_epi8(x, slash));
        m = _mm256_or_si256(m, _mm256_cmpeq_epi8(x, bslash));
        m = _mm256_or_si256(m, _mm256_cmpeq_epi8(x, del));
        {
            unsigned mask = (unsigned)_mm256_movemask_epi8(m);
            if (mask) return i + (size_t)__builtin_ctz(mask);
        }
    }
    return i + scan_plain_scalar(p + i, n - i);
}

MF_TARGET("avx512f,avx512bw")
static size_t scan_plain_avx512(const unsigned char *p, size_t n) {
    size_t i = 0;
    const __m512i lim = _mm512_set1_epi8(0x20);
    const __m512i pct = _mm512_set1_epi8('%');
    const __m512i slash = _mm512_set1_epi8('/');
    const __m512i bslash = _mm512_set1_epi8('\\');
    const __m512i del = _mm512_set1_epi8(0x7f);
    for (; i + 64 <= n; i += 64) {
        __m512i x = _mm512_loadu_si512((const void *)(p + i));
        __mmask64 m = _mm512_cmpeq_epi8_mask(_mm512_min_epu8(x, lim), x);
        m |= _mm512_cmpeq_epi8_mask(x, pct);
        m |= _mm512_cmpeq_epi8_mask(x, slash);
        m |= _mm512_cmpeq_epi8_mask(x, bslash);
        m |= _mm512_cmpeq_epi8_mask(x, del);
        if (m) return i + (size_t)__builtin_ctzll((unsigned long long)m);
    }
    if (i + 16 <= n) {
        size_t r = scan_plain_sse2(p + i, n - i);
        i += r;
    }
    return i + scan_plain_scalar(p + i, n - i);
}

/* --- Header end scan ----------------------------------------------------- */

ptrdiff_t mf_header_end_sse2(const char *data, size_t len);

MF_TARGET("avx2")
static ptrdiff_t header_end_avx2(const char *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i = 0;
    const __m256i cr = _mm256_set1_epi8(0x0d);
    if (len < 4) return -1;
    for (; i + 32 <= len; i += 32) {
        __m256i x = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        unsigned mask = (unsigned)_mm256_movemask_epi8(
            _mm256_cmpeq_epi8(x, cr));
        while (mask) {
            unsigned b = (unsigned)__builtin_ctz(mask);
            size_t pos = i + b;
            if (pos + 4 <= len && p[pos] == 0x0d && p[pos + 1] == 0x0a &&
                p[pos + 2] == 0x0d && p[pos + 3] == 0x0a)
                return (ptrdiff_t)(pos + 4);
            mask &= mask - 1;
        }
    }
    for (; i + 4 <= len; i++) {
        if (p[i] == 0x0d && p[i + 1] == 0x0a && p[i + 2] == 0x0d &&
            p[i + 3] == 0x0a)
            return (ptrdiff_t)(i + 4);
    }
    return -1;
}

MF_TARGET("avx512f,avx512bw")
static ptrdiff_t header_end_avx512(const char *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i = 0;
    const __m512i cr = _mm512_set1_epi8(0x0d);
    if (len < 4) return -1;
    for (; i + 64 <= len; i += 64) {
        __m512i x = _mm512_loadu_si512((const void *)(p + i));
        __mmask64 mask = _mm512_cmpeq_epi8_mask(x, cr);
        while (mask) {
            unsigned b = (unsigned)__builtin_ctzll((unsigned long long)mask);
            size_t pos = i + b;
            if (pos + 4 <= len && p[pos] == 0x0d && p[pos + 1] == 0x0a &&
                p[pos + 2] == 0x0d && p[pos + 3] == 0x0a)
                return (ptrdiff_t)(pos + 4);
            mask &= mask - 1;
        }
    }
    if (i < len) {
        ptrdiff_t r = mf_header_end_sse2(data + i, len - i);
        return r >= 0 ? r + (ptrdiff_t)i : -1;
    }
    return -1;
}

ptrdiff_t mf_header_end(const char *data, size_t len) {
    uint32_t f = mf_cpu_features();
    if (f & MF_CPU_AVX512) return header_end_avx512(data, len);
    if (f & MF_CPU_AVX2) return header_end_avx2(data, len);
    if (f & MF_CPU_SSE2) return mf_header_end_sse2(data, len);
    {
        size_t i;
        if (len < 4) return -1;
        for (i = 0; i + 4 <= len; i++)
            if (data[i] == 0x0d && data[i + 1] == 0x0a &&
                data[i + 2] == 0x0d && data[i + 3] == 0x0a)
                return (ptrdiff_t)(i + 4);
        return -1;
    }
}

size_t mf_scan_plain(const char *p, size_t n) {
    uint32_t f;
    if (!n) return 0;
    f = mf_cpu_features();
    if (f & MF_CPU_AVX512) return scan_plain_avx512((const unsigned char *)p, n);
    if (f & MF_CPU_AVX2) return scan_plain_avx2((const unsigned char *)p, n);
    if (f & MF_CPU_SSE2) return scan_plain_sse2((const unsigned char *)p, n);
    return scan_plain_scalar((const unsigned char *)p, n);
}

#else /* non-x86 */

uint32_t mf_cpu_features(void) { return 0; }

static size_t scan_plain_scalar(const unsigned char *p, size_t n) {
    size_t i = 0;
    for (; i < n; i++) {
        unsigned char ch = p[i];
        if (ch <= 0x20 || ch == 0x7f || ch == '%' || ch == '/' || ch == '\\')
            return i;
    }
    return n;
}

size_t mf_scan_plain(const char *p, size_t n) {
    return scan_plain_scalar((const unsigned char *)p, n);
}

#endif
