#ifndef MF_UTIL_H
#define MF_UTIL_H

#include "common.h"

#include <stddef.h>

/* Cache-line aligned zeroed allocation; free with free(). */
void *mf_aligned_calloc(size_t alignment, size_t size);

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buffer;

void buffer_free(Buffer *buffer);
/* Reset length to 0 while keeping a bounded reusable allocation. */
void buffer_clear(Buffer *buffer);
int buffer_reserve(Buffer *buffer, size_t extra);
int buffer_append(Buffer *buffer, const void *data, size_t len);
int buffer_puts(Buffer *buffer, const char *text);
int buffer_printf(Buffer *buffer, const char *format, ...);

#endif
