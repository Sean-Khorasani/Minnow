/* Routes a request to the backend implementation for its route type. */
#include "backend.h"

Backend *backend_create_proxy(const Route *route, const HttpRequest *request,
                              const char *raw_headers,
                              const char *client_addr,
                              const char *server_addr, uint16_t server_port,
                              const char *decoded_path,
                              const MfClient *client);
Backend *backend_create_fastcgi(const Route *route,
                                const HttpRequest *request,
                                const char *raw_headers,
                                const char *client_addr,
                                const char *server_addr, uint16_t server_port,
                                const char *decoded_path,
                                const MfClient *client);

Backend *backend_create(RouteType type, const Route *route,
                        const HttpRequest *request, const char *raw_headers,
                        const char *client_addr, const char *server_addr,
                        uint16_t server_port,
                        const char *decoded_path,
                        const MfClient *client) {
    if (type == ROUTE_FASTCGI)
        return backend_create_fastcgi(route, request, raw_headers,
                                      client_addr, server_addr, server_port,
                                      decoded_path, client);
    return backend_create_proxy(route, request, raw_headers, client_addr,
                                server_addr, server_port, decoded_path,
                                client);
}
