#ifndef MF_PROXY_H2_H
#define MF_PROXY_H2_H

#include "backend.h"

/* HTTP/2 upstream proxy backend (cleartext h2c prior knowledge, used for
 * gRPC and other HTTP/2 backends). The response is buffered and translated
 * into an HTTP/1.1-style response for the generic backend consumer. */
Backend *backend_create_proxy_h2(const Route *route, const HttpRequest *request,
                                 const char *raw_headers,
                                 const char *client_addr,
                                 const char *server_addr, uint16_t server_port,
                                 const char *decoded_path,
                                 const MfClient *client);

#endif
