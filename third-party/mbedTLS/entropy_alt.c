/* getrandom(2)-based entropy source for MBEDTLS_ENTROPY_HARDWARE_ALT. */
#include <errno.h>
#include <sys/random.h>
#include "mbedtls/entropy.h"
int mbedtls_hardware_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    size_t got = 0; (void)data;
    while (got < len) {
        ssize_t n = getrandom(output + got, len - got, 0);
        if (n < 0) { if (errno == EINTR) continue; return -1; }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    *olen = got; return 0;
}
