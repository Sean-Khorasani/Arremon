/* Hash-chained JSONL audit log writer/verifier (global audit_log). */
#define _GNU_SOURCE
#include "audit.h"
#include "common.h"
#include "sha256.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t audit_cfg_mu = PTHREAD_MUTEX_INITIALIZER;
static char audit_cfg_path[MF_PATH_LEN];
static int audit_cfg_core;

void mf_audit_configure(const char *path, int core_audit) {
    pthread_mutex_lock(&audit_cfg_mu);
    snprintf(audit_cfg_path, sizeof(audit_cfg_path), "%s", path ? path : "");
    audit_cfg_core = core_audit ? 1 : 0;
    pthread_mutex_unlock(&audit_cfg_mu);
}

static void audit_escape(Buffer *b, const char *s) {
    const unsigned char *p = (const unsigned char *)(s ? s : "");
    size_t i, n = strlen((const char *)p);
    for (i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c == '"' || c == '\\') {
            char esc[2] = { '\\', (char)c };
            buffer_append(b, esc, 2);
        } else if (c == '\n') {
            buffer_puts(b, "\\n");
        } else if (c == '\r') {
            buffer_puts(b, "\\r");
        } else if (c == '\t') {
            buffer_puts(b, "\\t");
        } else if (c < 0x20) {
            char ub[8];
            snprintf(ub, sizeof(ub), "\\u%04x", c);
            buffer_puts(b, ub);
        } else {
            buffer_append(b, (const char *)&c, 1);
        }
    }
}

/* Read the last complete JSONL record's seq and hash under the file lock. */
static int audit_read_tail(int fd, unsigned long long *seq_out,
                           char hash_out[65]) {
    struct stat st;
    char *buf;
    size_t cap;
    if (fstat(fd, &st) != 0) return -1;
    *seq_out = 0;
    hash_out[0] = 0;
    if (st.st_size <= 0) return 0;
    cap = 8192;
    if ((off_t)cap > st.st_size) cap = (size_t)st.st_size;
    buf = malloc(cap + 1);
    if (!buf) return -1;
    for (;;) {
        ssize_t n = pread(fd, buf, cap, st.st_size - (off_t)cap);
        size_t len, start, i;
        int found_nl = 0;
        char *line, *p;
        if (n <= 0) {
            free(buf);
            return -1;
        }
        buf[n] = 0;
        len = (size_t)n;
        while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) len--;
        start = 0;
        for (i = len; i > 0; i--) {
            if (buf[i - 1] == '\n') {
                start = i;
                found_nl = 1;
                break;
            }
        }
        if (!found_nl && (off_t)cap < st.st_size) {
            if (cap >= 65536) {
                free(buf);
                return -1;
            }
            cap *= 2;
            if ((off_t)cap > st.st_size) cap = (size_t)st.st_size;
            {
                char *nb = realloc(buf, cap + 1);
                if (!nb) {
                    free(buf);
                    return -1;
                }
                buf = nb;
            }
            continue;
        }
        line = buf + start;
        if (len <= start) {
            /* Trailing blank line; treat as empty chain. */
            free(buf);
            return 0;
        }
        p = strstr(line, "\"seq\":");
        if (p) *seq_out = strtoull(p + 6, NULL, 10);
        p = strstr(line, "\"hash\":\"");
        if (p && strlen(p + 8) >= 64) {
            memcpy(hash_out, p + 8, 64);
            hash_out[64] = 0;
        } else {
            hash_out[0] = 0;
        }
        free(buf);
        return 0;
    }
}

int mf_audit_write(const char *kind, const char *module, const char *event,
                   const char *detail, const char *client_ip,
                   const char *method, const char *path) {
    Buffer line = {0};
    time_t now;
    struct tm tm;
    char ts[32] = "";
    unsigned long long seq = 0;
    char prev[65] = "";
    unsigned char digest[32];
    char hex[65];
    Sha256 sh;
    int fd, rc = -1;
    char path_buf[MF_PATH_LEN];
    if (!event || !event[0]) return -1;
    pthread_mutex_lock(&audit_cfg_mu);
    snprintf(path_buf, sizeof(path_buf), "%s", audit_cfg_path);
    pthread_mutex_unlock(&audit_cfg_mu);
    if (!path_buf[0]) return 0;
    fd = open(path_buf, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        return -1;
    }
    if (audit_read_tail(fd, &seq, prev) != 0) goto done;
    now = time(NULL);
    if (gmtime_r(&now, &tm))
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tm);
    buffer_printf(&line, "{\"seq\":%llu,\"ts\":\"%s\",\"kind\":\"",
                  seq + 1, ts);
    audit_escape(&line, kind && kind[0] ? kind : "core");
    buffer_puts(&line, "\",\"module\":\"");
    audit_escape(&line, module ? module : "");
    buffer_puts(&line, "\",\"event\":\"");
    audit_escape(&line, event);
    buffer_puts(&line, "\",\"detail\":\"");
    audit_escape(&line, detail ? detail : "");
    buffer_puts(&line, "\"");
    if (client_ip && client_ip[0]) {
        buffer_puts(&line, ",\"client_ip\":\"");
        audit_escape(&line, client_ip);
        buffer_puts(&line, "\"");
    }
    if (method && method[0]) {
        buffer_puts(&line, ",\"method\":\"");
        audit_escape(&line, method);
        buffer_puts(&line, "\"");
    }
    if (path && path[0]) {
        buffer_puts(&line, ",\"path\":\"");
        audit_escape(&line, path);
        buffer_puts(&line, "\"");
    }
    buffer_printf(&line, ",\"prev_hash\":\"%s\"", prev);
    sha256_init(&sh);
    if (prev[0]) sha256_update(&sh, prev, strlen(prev));
    sha256_update(&sh, line.data ? line.data : "", line.len);
    sha256_final(&sh, digest);
    sha256_hex(digest, sizeof(digest), hex);
    buffer_puts(&line, ",\"hash\":\"");
    buffer_puts(&line, hex);
    buffer_puts(&line, "\"}\n");
    if (!line.data) goto done;
    {
        size_t off = 0, len = line.len;
        while (off < len) {
            ssize_t n = write(fd, line.data + off, len - off);
            if (n > 0) {
                off += (size_t)n;
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            goto done;
        }
        rc = off == len ? 0 : -1;
        if (rc == 0) (void)fsync(fd);
    }
done:
    (void)flock(fd, LOCK_UN);
    close(fd);
    buffer_free(&line);
    return rc;
}

int mf_audit_core_enabled(void) {
    int enabled;
    pthread_mutex_lock(&audit_cfg_mu);
    enabled = audit_cfg_core && audit_cfg_path[0] != 0;
    pthread_mutex_unlock(&audit_cfg_mu);
    return enabled;
}

int mf_audit_core_ex(const char *event, const char *detail,
                     const char *client_ip, const char *method,
                     const char *path) {
    if (!mf_audit_core_enabled()) return 0;
    return mf_audit_write("core", "arremon", event, detail, client_ip,
                          method, path);
}

int mf_audit_core(const char *event, const char *detail) {
    return mf_audit_core_ex(event, detail, NULL, NULL, NULL);
}
