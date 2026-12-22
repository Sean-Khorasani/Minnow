/* mandel.c — Mandelbrot escape-count kernel for the wasm-lab page.
 *
 * Freestanding C: no libc, no main, no imports. Compiled to wasm32 with:
 *
 *   clang --target=wasm32 -O2 -ffreestanding -fno-builtin -nostdlib \
 *         -c mandel.c -o mandel.o
 *   wasm-ld --no-entry --strip-all --export-memory \
 *           --export=setup --export=render_row --export=fb_ptr \
 *           --export=total --export=escaped \
 *           -o mandel.wasm mandel.o
 *
 * (examples/static-gallery/wasm/build.sh does exactly this.)
 *
 * The worker in assets/wasm-lab.worker.js instantiates the module, calls
 * setup(w, h) once, then render_row() per scanline on the main thread's
 * behalf — the whole escape-count loop runs in wasm. The finished frame is
 * read straight out of the exported linear memory with a Uint8Array view,
 * so the pixel path is wasm -> shared memory -> canvas, zero JS math.
 */
#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef double   f64;

/* 1 MiB frame buffer lives in the module's BSS: one byte per pixel, so up
 * to 1024x1024. Linear memory grows to fit it automatically. */
#define FB_CAPACITY (1u << 20)

static u8 framebuffer[FB_CAPACITY];
static u32 width;
static u32 height;
static u64 total_iters;
static u32 escaped_count;

/* Returns 0 on success, 1 when width*height does not fit the frame buffer. */
__attribute__((export_name("setup")))
u32 setup(u32 w, u32 h) {
    if (w == 0 || h == 0 || (w != 0 && (u64)w * (u64)h > FB_CAPACITY)) return 1;
    width = w;
    height = h;
    total_iters = 0;
    escaped_count = 0;
    for (u64 i = 0; i < (u64)w * (u64)h; i++) framebuffer[i] = 0;
    return 0;
}

/* One scanline of escape counts -> shade byte (0..255) per pixel.
 * Escapees shade linearly with their escape iteration; interior pixels
 * (never escaped within max_iter) get 255 so the set reads as solid. */
__attribute__((export_name("render_row")))
void render_row(u32 y, f64 cx, f64 cy, f64 scale, u32 max_iter) {
    if (y >= height) return;
    if (max_iter == 0) max_iter = 1;
    u8 *row = &framebuffer[(u64)y * (u64)width];
    const f64 half_w = (f64)width * 0.5;
    const f64 half_h = (f64)height * 0.5;
    const f64 inv = 255.0 / (f64)max_iter;

    for (u32 x = 0; x < width; x++) {
        const f64 cr = cx + ((f64)x - half_w) * scale;
        const f64 ci = cy + ((f64)y - half_h) * scale;
        f64 zr = 0.0;
        f64 zi = 0.0;
        u32 iter = 0;

        /* z <- z^2 + c, escape when |z|^2 > 4 */
        while ((zr * zr + zi * zi) <= 4.0) {
            const f64 nz = 2.0 * zr * zi + ci;
            zr = zr * zr - zi * zi + cr;
            zi = nz;
            iter++;
            if (iter >= max_iter) break;
        }

        total_iters++;
        if (iter < max_iter) escaped_count++;

        u32 shade = 255;
        if (iter < max_iter) {
            const f64 s = (f64)iter * inv;
            shade = s >= 255.0 ? 255 : (u32)s;
        }
        row[x] = (u8)shade;
    }
}

/* Offset of the frame buffer inside the exported linear memory. */
__attribute__((export_name("fb_ptr")))
u32 fb_ptr(void) {
    return (u32)(unsigned long)(uintptr_t)(void *)framebuffer;
}

/* Accumulated escape iterations across all rendered rows (BigInt in JS). */
__attribute__((export_name("total")))
u64 total(void) {
    return total_iters;
}

/* Pixels that escaped within max_iter (interior pixels excluded). */
__attribute__((export_name("escaped")))
u32 escaped(void) {
    return escaped_count;
}
