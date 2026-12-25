/* Minimal systemd sd_notify() client (no libsystemd dependency).
 * Sends one newline-terminated state datagram to $NOTIFY_SOCKET. Failures
 * are best-effort and silent so the server also runs outside systemd. */
#include "common.h"

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

void mf_notify(const char *state) {
    const char *path = getenv("NOTIFY_SOCKET");
    struct sockaddr_un sun;
    socklen_t len;
    int fd;
    size_t slen;
    char msg[512];

    if (!path || !path[0] || !state || !state[0]) return;
    if (strlen(path) >= sizeof(sun.sun_path)) return;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    if (path[0] == '@') {
        /* Linux abstract namespace: leading NUL + path without '@'. */
        memcpy(sun.sun_path + 1, path + 1, strlen(path + 1));
        len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                          strlen(path));
    } else {
        memcpy(sun.sun_path, path, strlen(path) + 1);
        len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) +
                          strlen(path) + 1);
    }
    slen = strlen(state);
    if (slen > sizeof(msg) - 2) slen = sizeof(msg) - 2;
    memcpy(msg, state, slen);
    if (slen == 0 || msg[slen - 1] != '\n') msg[slen++] = '\n';
    fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return;
    (void)sendto(fd, msg, slen, MSG_NOSIGNAL, (struct sockaddr *)&sun, len);
    close(fd);
}
