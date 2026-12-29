/* Redis session store provider module (P6 ecosystem).
 *
 * Registers the `redis` session store (ABI v1.11 register_session_store)
 * selected by global `session_store redis`. Operations are asynchronous:
 * RESP commands run on the host offload pool from a module job and their
 * completions are delivered on the event-loop thread.
 *
 * Config (global module block):
 *   host <name|ip>        default 127.0.0.1
 *   port <1..65535>       default 6379
 *   timeout_ms <50..30000> default 1000
 *   prefix <string>       key namespace prefix (default "minnow:sess:")
 *   username <name>       optional ACL username for AUTH
 *   password <secret>     optional AUTH password (never logged)
 *   tls 0|1               use TLS (default 0)
 *   tls_verify 0|1        verify TLS peer/hostname (default 1)
 *   tls_ca <path>         optional PEM CA bundle for TLS verification
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "../common/modcfg.h"

#define SR_MAX_KEY 1024u
#define SR_MAX_VALUE (256u * 1024u)
#define SR_MAX_REPLY (512u * 1024u)

typedef struct {
    const mf_host_api *host;
    char host_name[256];
    uint16_t port;
    int timeout_ms;
    char prefix[128];
    char username[128];
    char password[256];
    char tls_ca[512];
    int use_tls;
    int tls_verify;
    int configured;
} SessionRedis;

typedef struct {
    SessionRedis cfg;
    int op; /* 0 = get, 1 = set, 2 = del */
    unsigned char *key;
    size_t key_len;
    unsigned char *value;
    size_t value_len;
    uint32_t ttl_sec;
    void (*get_done)(void *ud, int found, const unsigned char *value,
                     size_t value_len);
    void (*set_done)(void *ud, int ok);
    void *ud;
    int found;
    int ok;
    unsigned char *result;
    size_t result_len;
} RedisJob;

typedef struct {
    unsigned char *p;
    size_t len;
    size_t cap;
} RBuf;

typedef struct {
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
} RConn;

static int rb_reserve(RBuf *b, size_t extra) {
    size_t need, cap;
    unsigned char *np;
    if (extra > SIZE_MAX - b->len) return -1;
    need = b->len + extra;
    if (need <= b->cap) return 0;
    cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    np = realloc(b->p, cap);
    if (!np) return -1;
    b->p = np;
    b->cap = cap;
    return 0;
}

static int rb_append(RBuf *b, const void *data, size_t len) {
    if (rb_reserve(b, len)) return -1;
    if (len) memcpy(b->p + b->len, data, len);
    b->len += len;
    return 0;
}

static int rb_puts(RBuf *b, const char *s) {
    return rb_append(b, s, strlen(s));
}

static int rb_printf(RBuf *b, const char *fmt, ...) {
    char tmp[128];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return -1;
    return rb_append(b, tmp, (size_t)n);
}

static void conn_close(RConn *c) {
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_free(c->ssl);
        c->ssl = NULL;
    }
    if (c->ctx) {
        SSL_CTX_free(c->ctx);
        c->ctx = NULL;
    }
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
}

static int set_socket_timeouts(int fd, int timeout_ms) {
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0)
        return -1;
    return 0;
}

static int connect_host(const SessionRedis *cfg, int *err_out) {
    struct addrinfo hints, *res = NULL, *ai;
    char port[16];
    int fd = -1, rc;
    *err_out = 1;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port, sizeof(port), "%u", (unsigned)cfg->port);
    if (getaddrinfo(cfg->host_name, port, &hints, &res) != 0 || !res)
        return -1;
    for (ai = res; ai; ai = ai->ai_next) {
        int flags;
        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC,
                    ai->ai_protocol);
        if (fd < 0) continue;
        flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            close(fd);
            fd = -1;
            continue;
        }
        rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc != 0 && errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        if (rc != 0) {
            struct pollfd pfd;
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            rc = poll(&pfd, 1, cfg->timeout_ms);
            if (rc <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 ||
                soerr != 0) {
                close(fd);
                fd = -1;
                continue;
            }
        }
        if (fcntl(fd, F_SETFL, flags) < 0 ||
            set_socket_timeouts(fd, cfg->timeout_ms) != 0) {
            close(fd);
            fd = -1;
            continue;
        }
        *err_out = 0;
        break;
    }
    freeaddrinfo(res);
    return fd;
}

static int conn_open_tls(RConn *c, const SessionRedis *cfg) {
    int is_ip = 0;
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx) return -1;
    if (SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) != 1) return -1;
    if (cfg->tls_verify) {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
        if (cfg->tls_ca[0]) {
            if (SSL_CTX_load_verify_locations(c->ctx, cfg->tls_ca, NULL) != 1)
                return -1;
        } else if (SSL_CTX_set_default_verify_paths(c->ctx) != 1) {
            return -1;
        }
    } else {
        SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
    }
    c->ssl = SSL_new(c->ctx);
    if (!c->ssl) return -1;
    if (SSL_set_fd(c->ssl, c->fd) != 1) return -1;
    {
        unsigned char addr4[4], addr6[16];
        if (inet_pton(AF_INET, cfg->host_name, addr4) == 1 ||
            inet_pton(AF_INET6, cfg->host_name, addr6) == 1)
            is_ip = 1;
    }
    if (!is_ip) {
        SSL_set_tlsext_host_name(c->ssl, cfg->host_name);
        if (cfg->tls_verify) SSL_set1_host(c->ssl, cfg->host_name);
    } else if (cfg->tls_verify) {
        X509_VERIFY_PARAM *param = SSL_get0_param(c->ssl);
        X509_VERIFY_PARAM_set1_ip_asc(param, cfg->host_name);
    }
    if (SSL_connect(c->ssl) != 1) return -1;
    return 0;
}

static ssize_t conn_write(RConn *c, const void *data, size_t len) {
    if (c->ssl) {
        int n = SSL_write(c->ssl, data, (int)(len > 65536 ? 65536 : len));
        return n > 0 ? (ssize_t)n : -1;
    }
    for (;;) {
        ssize_t n = send(c->fd, data, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

static int conn_write_all(RConn *c, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    while (len) {
        size_t chunk = len > 65536 ? 65536 : len;
        ssize_t n = conn_write(c, p, chunk);
        if (n <= 0) return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static ssize_t conn_read(RConn *c, void *buf, size_t len) {
    if (c->ssl) {
        int n = SSL_read(c->ssl, buf, (int)(len > 65536 ? 65536 : len));
        return n > 0 ? (ssize_t)n : -1;
    }
    for (;;) {
        ssize_t n = recv(c->fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

static int conn_read_exact(RConn *c, unsigned char *buf, size_t len) {
    while (len) {
        ssize_t n = conn_read(c, buf, len);
        if (n <= 0) return -1;
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

/* Read one CRLF-terminated response line (without CRLF) into line. */
static int conn_read_line(RConn *c, char *line, size_t cap) {
    size_t n = 0;
    for (;;) {
        unsigned char ch;
        if (conn_read_exact(c, &ch, 1) != 0) return -1;
        if (ch == '\r') {
            unsigned char lf;
            if (conn_read_exact(c, &lf, 1) != 0 || lf != '\n') return -1;
            line[n] = 0;
            return 0;
        }
        if (ch == '\n' || n + 1 >= cap) return -1;
        line[n++] = (char)ch;
    }
}

static int resp_append_arg(RBuf *b, const char *data, size_t len) {
    if (rb_printf(b, "$%zu\r\n", len)) return -1;
    if (rb_append(b, data, len)) return -1;
    return rb_puts(b, "\r\n");
}

static int resp_send_command(RConn *c, int argc, const char *const *argv,
                             const size_t *lens) {
    RBuf b = {0};
    int i, rc = -1;
    if (rb_printf(&b, "*%d\r\n", argc)) goto done;
    for (i = 0; i < argc; i++)
        if (resp_append_arg(&b, argv[i], lens[i])) goto done;
    if (conn_write_all(c, b.p, b.len) != 0) goto done;
    rc = 0;
done:
    free(b.p);
    return rc;
}

/* Read a RESP status/integer/bulk reply. For get_expected=1, bulk values are
 * returned in *out (owned). Returns 0 success, -1 protocol/io error. */
static int resp_read_reply(RConn *c, int get_expected, int *found,
                           unsigned char **out, size_t *out_len) {
    char line[512];
    if (conn_read_line(c, line, sizeof(line)) != 0) return -1;
    if (line[0] == '+' || line[0] == ':') {
        if (get_expected) {
            *found = 0;
            return 0;
        }
        return 0;
    }
    if (line[0] == '-') return -1;
    if (line[0] == '$' && get_expected) {
        char *end = NULL;
        long long len;
        errno = 0;
        len = strtoll(line + 1, &end, 10);
        if (errno || !end || *end) return -1;
        if (len == -1) {
            *found = 0;
            return 0;
        }
        if (len < 0 || (size_t)len > SR_MAX_REPLY) return -1;
        if (len == 0) {
            *found = 1;
            *out = NULL;
            *out_len = 0;
            return 0;
        }
        {
            unsigned char *val = malloc((size_t)len);
            unsigned char crlf[2];
            if (!val) return -1;
            if (conn_read_exact(c, val, (size_t)len) != 0 ||
                conn_read_exact(c, crlf, 2) != 0 ||
                crlf[0] != '\r' || crlf[1] != '\n') {
                free(val);
                return -1;
            }
            *found = 1;
            *out = val;
            *out_len = (size_t)len;
            return 0;
        }
    }
    return -1;
}

static int redis_connect(RConn *c, const SessionRedis *cfg) {
    int err = 0;
    c->fd = connect_host(cfg, &err);
    if (c->fd < 0) return -1;
    if (cfg->use_tls && conn_open_tls(c, cfg) != 0) {
        conn_close(c);
        return -1;
    }
    return 0;
}

static int redis_auth(RConn *c, const SessionRedis *cfg) {
    const char *argv[3];
    size_t lens[3];
    int argc;
    if (!cfg->password[0]) return 0;
    if (cfg->username[0]) {
        argv[0] = "AUTH";
        argv[1] = cfg->username;
        argv[2] = cfg->password;
        lens[0] = 4;
        lens[1] = strlen(cfg->username);
        lens[2] = strlen(cfg->password);
        argc = 3;
    } else {
        argv[0] = "AUTH";
        argv[1] = cfg->password;
        lens[0] = 4;
        lens[1] = strlen(cfg->password);
        argc = 2;
    }
    if (resp_send_command(c, argc, argv, lens) != 0) return -1;
    {
        char line[512];
        if (conn_read_line(c, line, sizeof(line)) != 0) return -1;
        if (line[0] != '+' || !strcmp(line, "-")) return line[0] == '+' ? 0 : -1;
    }
    return 0;
}

static void redis_do_job(RedisJob *j) {
    RConn c;
    int rc = -1;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    j->found = -1;
    j->ok = 0;
    if (redis_connect(&c, &j->cfg) != 0) goto done;
    if (redis_auth(&c, &j->cfg) != 0) goto done;
    if (j->op == 0) {
        const char *argv[2] = {"GET", (const char *)j->key};
        size_t lens[2];
        lens[0] = 3;
        lens[1] = j->key_len;
        if (resp_send_command(&c, 2, argv, lens) != 0) goto done;
        rc = resp_read_reply(&c, 1, &j->found, &j->result, &j->result_len);
    } else if (j->op == 1) {
        char ttl[32];
        const char *argv[5];
        size_t lens[5];
        int argc = 3;
        argv[0] = "SET";
        argv[1] = (const char *)j->key;
        argv[2] = (const char *)j->value;
        lens[0] = 3;
        lens[1] = j->key_len;
        lens[2] = j->value_len;
        if (j->ttl_sec) {
            int n = snprintf(ttl, sizeof(ttl), "%u", j->ttl_sec);
            if (n <= 0 || (size_t)n >= sizeof(ttl)) goto done;
            argv[3] = "EX";
            argv[4] = ttl;
            lens[3] = 2;
            lens[4] = (size_t)n;
            argc = 5;
        }
        if (resp_send_command(&c, argc, argv, lens) != 0) goto done;
        {
            int found = 0;
            rc = resp_read_reply(&c, 0, &found, NULL, NULL);
        }
        if (rc == 0) j->ok = 1;
    } else {
        const char *argv[2] = {"DEL", (const char *)j->key};
        size_t lens[2];
        lens[0] = 3;
        lens[1] = j->key_len;
        if (resp_send_command(&c, 2, argv, lens) != 0) goto done;
        {
            int found = 0;
            rc = resp_read_reply(&c, 0, &found, NULL, NULL);
        }
        if (rc == 0) j->ok = 1;
    }
done:
    if (rc != 0 && j->op == 0) j->found = -1;
    if (rc != 0 && j->op != 0) j->ok = 0;
    conn_close(&c);
}

static void redis_work(void *arg) {
    redis_do_job((RedisJob *)arg);
}

static void redis_done(void *arg) {
    RedisJob *j = (RedisJob *)arg;
    if (j->op == 0) {
        if (j->get_done)
            j->get_done(j->ud, j->found, j->result, j->result_len);
    } else {
        if (j->set_done) j->set_done(j->ud, j->ok);
    }
    free(j->result);
    free(j->key);
    free(j->value);
    free(j);
}

static unsigned char *make_prefixed_key(const SessionRedis *cfg,
                                        const char *key, size_t key_len,
                                        size_t *out_len) {
    size_t plen = strlen(cfg->prefix), total;
    unsigned char *full;
    if (!key_len || key_len > SR_MAX_KEY) return NULL;
    if (plen > 4096 - key_len) return NULL;
    total = plen + key_len;
    full = malloc(total);
    if (!full) return NULL;
    if (plen) memcpy(full, cfg->prefix, plen);
    memcpy(full + plen, key, key_len);
    *out_len = total;
    return full;
}

static int redis_get(mf_module *m, const char *key, size_t key_len,
                     void (*done)(void *ud, int found,
                                  const unsigned char *value,
                                  size_t value_len), void *ud) {
    SessionRedis *sr = (SessionRedis *)m;
    RedisJob *j;
    if (!sr || !key || !key_len || !done) return -1;
    j = calloc(1, sizeof(*j));
    if (!j) return -1;
    j->cfg = *sr;
    j->op = 0;
    j->key = make_prefixed_key(sr, key, key_len, &j->key_len);
    if (!j->key) {
        free(j);
        return -1;
    }
    j->get_done = done;
    j->ud = ud;
    if (sr->host->async_submit(m, redis_work, redis_done, j) != 0) {
        free(j->key);
        free(j);
        return -1;
    }
    return 0;
}

static int redis_set(mf_module *m, const char *key, size_t key_len,
                     const unsigned char *value, size_t value_len,
                     uint32_t ttl_sec, void (*done)(void *ud, int ok),
                     void *ud) {
    SessionRedis *sr = (SessionRedis *)m;
    RedisJob *j;
    if (!sr || !key || !key_len || (!value && value_len) ||
        value_len > SR_MAX_VALUE || !done)
        return -1;
    j = calloc(1, sizeof(*j));
    if (!j) return -1;
    j->cfg = *sr;
    j->op = 1;
    j->key = make_prefixed_key(sr, key, key_len, &j->key_len);
    if (!j->key) {
        free(j);
        return -1;
    }
    if (value_len) {
        j->value = malloc(value_len);
        if (!j->value) {
            free(j->key);
            free(j);
            return -1;
        }
        memcpy(j->value, value, value_len);
        j->value_len = value_len;
    }
    j->ttl_sec = ttl_sec;
    j->set_done = done;
    j->ud = ud;
    if (sr->host->async_submit(m, redis_work, redis_done, j) != 0) {
        free(j->value);
        free(j->key);
        free(j);
        return -1;
    }
    return 0;
}

static int redis_del(mf_module *m, const char *key, size_t key_len,
                     void (*done)(void *ud, int ok), void *ud) {
    SessionRedis *sr = (SessionRedis *)m;
    RedisJob *j;
    if (!sr || !key || !key_len || !done) return -1;
    j = calloc(1, sizeof(*j));
    if (!j) return -1;
    j->cfg = *sr;
    j->op = 2;
    j->key = make_prefixed_key(sr, key, key_len, &j->key_len);
    if (!j->key) {
        free(j);
        return -1;
    }
    j->set_done = done;
    j->ud = ud;
    if (sr->host->async_submit(m, redis_work, redis_done, j) != 0) {
        free(j->key);
        free(j);
        return -1;
    }
    return 0;
}

static int valid_token(const char *s, size_t cap) {
    size_t n = strlen(s), i;
    if (!n || n >= cap) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    SessionRedis *sr = (SessionRedis *)m;
    ModCfg it;
    char line[1024];
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "session_redis: module block must be global");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "host") && n == 2) {
            if (!valid_token(a[1], sizeof(sr->host_name))) goto bad;
            snprintf(sr->host_name, sizeof(sr->host_name), "%s", a[1]);
        } else if (!strcmp(a[0], "port") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 1 || v > 65535) goto bad;
            sr->port = (uint16_t)v;
        } else if (!strcmp(a[0], "timeout_ms") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 50 || v > 30000) goto bad;
            sr->timeout_ms = (int)v;
        } else if (!strcmp(a[0], "prefix") && n == 2) {
            if (!valid_token(a[1], sizeof(sr->prefix))) goto bad;
            snprintf(sr->prefix, sizeof(sr->prefix), "%s", a[1]);
        } else if (!strcmp(a[0], "username") && n == 2) {
            if (strlen(a[1]) >= sizeof(sr->username)) goto bad;
            snprintf(sr->username, sizeof(sr->username), "%s", a[1]);
        } else if (!strcmp(a[0], "password") && n == 2) {
            if (strlen(a[1]) >= sizeof(sr->password)) goto bad;
            snprintf(sr->password, sizeof(sr->password), "%s", a[1]);
        } else if (!strcmp(a[0], "tls") && n == 2) {
            if (!strcmp(a[1], "1")) sr->use_tls = 1;
            else if (!strcmp(a[1], "0")) sr->use_tls = 0;
            else goto bad;
        } else if (!strcmp(a[0], "tls_verify") && n == 2) {
            if (!strcmp(a[1], "1")) sr->tls_verify = 1;
            else if (!strcmp(a[1], "0")) sr->tls_verify = 0;
            else goto bad;
        } else if (!strcmp(a[0], "tls_ca") && n == 2) {
            if (!a[1][0] || strlen(a[1]) >= sizeof(sr->tls_ca)) goto bad;
            snprintf(sr->tls_ca, sizeof(sr->tls_ca), "%s", a[1]);
        } else {
            goto bad;
        }
    }
    sr->configured = 1;
    return MF_STATUS_OK;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "session_redis: invalid config directive/value");
    return MF_STATUS_ERR;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    SessionRedis *sr;
    mf_session_store_ops ops;
    if (!host || !host->register_session_store || !host->async_submit) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "session_redis: host API too old (needs ABI v1.11)");
        return MF_STATUS_ERR;
    }
    sr = calloc(1, sizeof(*sr));
    if (!sr) return MF_STATUS_ERR;
    sr->host = host;
    snprintf(sr->host_name, sizeof(sr->host_name), "127.0.0.1");
    sr->port = 6379;
    sr->timeout_ms = 1000;
    snprintf(sr->prefix, sizeof(sr->prefix), "minnow:sess:");
    sr->tls_verify = 1;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "redis";
    ops.get = redis_get;
    ops.set = redis_set;
    ops.del = redis_del;
    if (host->register_session_store((mf_module *)sr, &ops, err) !=
        MF_STATUS_OK) {
        free(sr);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)sr;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    free(m);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.session_redis",
    .name = "session_redis",
    .version = "1.0.0",
    .description = "asynchronous Redis session store provider",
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
