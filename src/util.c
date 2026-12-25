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
    va_list ap, copy;
    int len;
    va_start(ap, format);
    va_copy(copy, ap);
    len = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (len < 0 || buffer_reserve(buffer, (size_t)len)) {
        va_end(ap);
        return -1;
    }
    vsnprintf(buffer->data + buffer->len, buffer->cap - buffer->len, format, ap);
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
