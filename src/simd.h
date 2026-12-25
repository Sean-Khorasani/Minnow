#ifndef MF_SIMD_H
#define MF_SIMD_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* Runtime-detected x86 CPU features. Code paths requiring newer ISA
 * extensions are compiled with function target attributes and only called
 * when both the CPU and the OS (XCR0) enable them. */
#define MF_CPU_SSE2   1u
#define MF_CPU_AVX2   2u
#define MF_CPU_AVX512 4u

uint32_t mf_cpu_features(void);

/* Return the index of the first byte in p[0..n) that needs special URL
 * processing (control byte <= 0x20, 0x7f, '%', '/' or '\\'), or n if the
 * whole range is plain. */
size_t mf_scan_plain(const char *p, size_t n);

#endif /* MF_SIMD_H */
