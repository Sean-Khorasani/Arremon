#ifndef MF_HTTP_CLIENT_H
#define MF_HTTP_CLIENT_H

#include "common.h"
#include <arremon/abi.h>

/* Blocking module HTTP client. Supports HTTP/1.1, cleartext HTTP/2 (h2c)
 * and TLS ALPN h2, with a per-worker pooled HTTP/2 connection cache,
 * HPACK, flow control, GOAWAY retirement, streaming callbacks and
 * cancellation. Intended for module background/offload threads only. */
mf_status mf_http_client_request(const char *method, const char *url,
                                const char **headers, size_t nheaders,
                                const void *body, size_t body_len,
                                const mf_http_options *opts,
                                mf_http_response *resp, mf_error *err);
void mf_http_client_cleanup(void);

#endif /* MF_HTTP_CLIENT_H */
