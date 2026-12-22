#ifndef MF_CLIENT_H
#define MF_CLIENT_H

#include <stddef.h>
#include <sys/types.h>

/* Client-side byte stream handed to streaming backends and WebSocket
 * tunnels. The server owns the socket/TLS state; modules move plaintext
 * through these callbacks and never touch the raw client fd, so TLS
 * connections can never be bypassed by a direct write/read.
 *
 * write(): queue plaintext for the client. Returns the number of bytes
 *          accepted (0..len); 0 means backpressure (retry the remainder
 *          later), -1 is a fatal client error.
 * read():  read decrypted client bytes. Returns >0 bytes read, 0 on EOF,
 *          -1 on a fatal error, -2 when no data is currently available
 *          (would block; the server's epoll interest drives the retry). */
typedef struct MfClient {
    void *ctx;
    ssize_t (*write)(void *ctx, const void *data, size_t len);
    ssize_t (*read)(void *ctx, void *buf, size_t cap);
} MfClient;

#endif /* MF_CLIENT_H */
