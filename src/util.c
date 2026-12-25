#include "util.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void buffer_free(Buffer *buffer) {
    free(buffer->data);
    memset(buffer, 0, sizeof(*buffer));
}

void buffer_clear(Buffer *buffer) {
    if (!buffer) return;
    if (buffer->cap > 262144u) { /* don't pin very large buffers per conn */
        buffer_free(buffer);
        return;
    }
    buffer->len = 0;
    if (buffer->data) buffer->data[0] = 0;
}

int buffer_reserve(Buffer *buffer, size_t extra) {
    size_t need, cap;
    char *data;
    if (extra > SIZE_MAX - buffer->len - 1) return -1;
    need = buffer->len + extra + 1;
    if (need <= buffer->cap) return 0;
    cap = buffer->cap ? buffer->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) { cap = need; break; }
        cap *= 2;
    }
    data = (char *)realloc(buffer->data, cap);
    if (!data) return -1;
    buffer->data = data;
    buffer->cap = cap;
    return 0;
}

int buffer_append(Buffer *buffer, const void *data, size_t len) {
    if (buffer_reserve(buffer, len)) return -1;
    if (len) memcpy(buffer->data + buffer->len, data, len);
    buffer->len += len;
    buffer->data[buffer->len] = 0;
    return 0;
}

int buffer_puts(Buffer *buffer, const char *text) {
    return buffer_append(buffer, text, strlen(text));
}

int buffer_printf(Buffer *buffer, const char *format, ...) {
    char stack[512];
    va_list ap;
    int len;
    va_start(ap, format);
    len = vsnprintf(stack, sizeof(stack), format, ap);
    va_end(ap);
    if (len < 0) return -1;
    if ((size_t)len < sizeof(stack))
        return buffer_append(buffer, stack, (size_t)len);
    if (buffer_reserve(buffer, (size_t)len)) return -1;
    va_start(ap, format);
    vsnprintf(buffer->data + buffer->len, buffer->cap - buffer->len, format,
              ap);
    va_end(ap);
    buffer->len += (size_t)len;
    return 0;
}

void *mf_aligned_calloc(size_t alignment, size_t size) {
    void *p = NULL;
    size_t align = alignment < sizeof(void *) ? sizeof(void *) : alignment;
    if ((align & (align - 1)) != 0) return NULL;
    if (posix_memalign(&p, align, size ? size : 1) != 0) return NULL;
    memset(p, 0, size);
    return p;
}
