/* WebTransport UDP proxy handler module (P6 ecosystem).
 *
 * Bridges WebTransport stream frames and datagrams to a configured UDP
 * upstream. Bidirectional client streams and datagrams exchange one datagram
 * per callback (bounded timeout); client unidirectional streams are forwarded
 * one-way. Server-initiated open-uni:/open-bidi: demo markers are preserved
 * for compatibility with the WebTransport probe.
 *
 * Config (global module block):
 *   udp_upstream <host:port>   required UDP backend (IPv6: [addr]:port)
 *   timeout_ms <5..1000>       reply wait, default 100
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "../common/modcfg.h"

typedef struct {
    const mf_host_api *host;
    int fd;
    int timeout_ms;
    int configured;
} WtProxy;

static int parse_upstream(const char *s, char *host, size_t hcap,
                          char *port, size_t pcap) {
    const char *colon;
    size_t hl;
    if (!s || !s[0]) return -1;
    if (s[0] == '[') {
        const char *close = strchr(s, ']');
        if (!close || close[1] != ':') return -1;
        hl = (size_t)(close - s - 1);
        if (!hl || hl >= hcap || !close[2] || strlen(close + 2) >= pcap)
            return -1;
        memcpy(host, s + 1, hl);
        host[hl] = 0;
        snprintf(port, pcap, "%s", close + 2);
        return 0;
    }
    colon = strrchr(s, ':');
    if (!colon || colon == s || !colon[1]) return -1;
    hl = (size_t)(colon - s);
    if (hl >= hcap || strlen(colon + 1) >= pcap) return -1;
    memcpy(host, s, hl);
    host[hl] = 0;
    snprintf(port, pcap, "%s", colon + 1);
    return 0;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    WtProxy *p = (WtProxy *)m;
    ModCfg it;
    char line[512], upstream[300] = "", host[256], port[16];
    int timeout_ms = p->timeout_ms;
    struct addrinfo hints, *res = NULL, *ai;
    int fd = -1;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: module block must be global");
        return MF_STATUS_ERR;
    }
    if (p->configured) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: duplicate module block");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "udp_upstream") && n == 2) {
            if (strlen(a[1]) >= sizeof(upstream)) goto bad;
            snprintf(upstream, sizeof(upstream), "%s", a[1]);
        } else if (!strcmp(a[0], "timeout_ms") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 5 || v > 1000) goto bad;
            timeout_ms = (int)v;
        } else {
            goto bad;
        }
    }
    if (!upstream[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: udp_upstream is required");
        return MF_STATUS_ERR;
    }
    if (parse_upstream(upstream, host, sizeof(host), port, sizeof(port)))
        goto bad;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: cannot resolve udp_upstream");
        return MF_STATUS_ERR;
    }
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                    ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            /* remember textual peer for docs/debug via host log? not needed */
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: cannot connect UDP upstream");
        return MF_STATUS_ERR;
    }
    p->fd = fd;
    p->timeout_ms = timeout_ms;
    p->configured = 1;
    return MF_STATUS_OK;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "wt_proxy: invalid config directive/value");
    return MF_STATUS_ERR;
}

static int wtp_exchange(WtProxy *p, const void *payload, size_t slen,
                        unsigned char *reply, size_t rcap, size_t *rlen,
                        int want_reply) {
    ssize_t n;
    struct pollfd pfd;
    int pr;
    *rlen = 0;
    if (p->fd < 0 || !payload || slen == 0 || slen > 65507) return -1;
    do {
        n = send(p->fd, payload, slen, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)slen) return -1;
    if (!want_reply) return 0;
    pfd.fd = p->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    pr = poll(&pfd, 1, p->timeout_ms);
    if (pr <= 0) return -1;
    do {
        n = recv(p->fd, reply, rcap, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0) return -1;
    *rlen = (size_t)n;
    return 0;
}

static void on_stream(mf_module *m, uint64_t sid, uint64_t stid, int is_uni,
                      const unsigned char *data, size_t len, int fin) {
    WtProxy *p = (WtProxy *)m;
    const mf_host_api *h = p->host;
    if (data && len && !is_uni) {
        if (len >= 9 && !memcmp(data, "open-uni:", 9)) {
            uint64_t nid = h->wt_open_stream(m, sid, 1);
            if (nid) (void)h->wt_send_stream(m, sid, nid, data + 9, len - 9, 1);
            (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
            return;
        }
        if (len >= 10 && !memcmp(data, "open-bidi:", 10)) {
            uint64_t nid = h->wt_open_stream(m, sid, 0);
            if (nid) (void)h->wt_send_stream(m, sid, nid, data + 10, len - 10, 0);
            (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
            return;
        }
    }
    if (data && len) {
        unsigned char reply[8192];
        size_t rlen = 0;
        if (is_uni) {
            (void)wtp_exchange(p, data, len, reply, sizeof(reply), &rlen, 1);
        } else if (wtp_exchange(p, data, len, reply, sizeof(reply), &rlen, 1) == 0) {
            if (rlen) (void)h->wt_send_stream(m, sid, stid, reply, rlen, 0);
        }
    }
    if (fin && !is_uni)
        (void)h->wt_send_stream(m, sid, stid, NULL, 0, 1);
}

static void on_datagram(mf_module *m, uint64_t sid, const unsigned char *data,
                        size_t len) {
    WtProxy *p = (WtProxy *)m;
    const mf_host_api *h = p->host;
    unsigned char reply[8192];
    size_t rlen = 0;
    if (!data || !len) return;
    if (wtp_exchange(p, data, len, reply, sizeof(reply), &rlen, 1) == 0 &&
        rlen)
        (void)h->wt_send_datagram(m, sid, reply, rlen);
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    WtProxy *p;
    mf_wt_ops ops;
    if (!host || !host->register_wt || !host->wt_send_stream ||
        !host->wt_send_datagram || !host->wt_open_stream) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "wt_proxy: host API missing WebTransport hooks");
        return MF_STATUS_ERR;
    }
    p = calloc(1, sizeof(*p));
    if (!p) return MF_STATUS_ERR;
    p->host = host;
    p->fd = -1;
    p->timeout_ms = 100;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "wt_proxy";
    ops.on_stream = on_stream;
    ops.on_datagram = on_datagram;
    if (host->register_wt((mf_module *)p, &ops, err) != MF_STATUS_OK) {
        free(p);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)p;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    WtProxy *p = (WtProxy *)m;
    if (!p) return;
    if (p->fd >= 0) close(p->fd);
    free(p);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.wt_proxy",
    .name = "wt_proxy",
    .version = "1.0.0",
    .description = "WebTransport streams/datagrams UDP upstream proxy",
    .license = "MIT",
    .flags = 0,
    .init = mod_init,
    .shutdown = mod_shutdown,
    .configure = mod_configure
};

MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj,
                                                   uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
