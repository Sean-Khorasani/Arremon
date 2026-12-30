/* Fixture module for the STREAM phase: rewrites SSE/streaming HTTP body
 * chunks (same-length replacement) and WebSocket text/binary frames
 * (re-encoded with potentially different payload length). */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct mf_site_cfg {
    char body_from[128], body_to[128];
    char frame_from[128], frame_to[128];
};

typedef struct { const mf_host_api *host; } ModCtx;

static void trim(char *s) {
    size_t n = strlen(s), i;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
                 s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = 0;
    for (i = 0; s[i] == ' ' || s[i] == '\t'; i++) {}
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

static int parse_cfg(const char *g, size_t gl, const char *site, size_t sl,
                     struct mf_site_cfg *c, mf_error *err) {
    const char *parts[2] = {g, site};
    size_t lens[2] = {gl, sl};
    int pi;
    memset(c, 0, sizeof(*c));
    for (pi = 0; pi < 2; pi++) {
        const char *p = parts[pi];
        size_t left = lens[pi];
        while (p && left) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            char line[1024], kw[64], a[128], b[128];
            if (ll >= sizeof(line)) ll = sizeof(line) - 1;
            memcpy(line, p, ll);
            line[ll] = 0;
            trim(line);
            if (line[0] && line[0] != '#') {
                a[0] = b[0] = 0;
                if (sscanf(line, "%63s %127s %127s", kw, a, b) >= 2) {
                    if (!strcmp(kw, "body_replace") && b[0]) {
                        snprintf(c->body_from, sizeof(c->body_from), "%s", a);
                        snprintf(c->body_to, sizeof(c->body_to), "%s", b);
                    } else if (!strcmp(kw, "frame_replace") && b[0]) {
                        snprintf(c->frame_from, sizeof(c->frame_from), "%s", a);
                        snprintf(c->frame_to, sizeof(c->frame_to), "%s", b);
                    } else if (err && !err->message[0]) {
                        snprintf(err->message, sizeof(err->message),
                                 "test_stream: unknown/invalid directive %s", kw);
                    }
                }
            }
            if (!nl) break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
    }
    if (err && err->message[0]) return MF_STATUS_ERR;
    return MF_STATUS_OK;
}

static mf_status compile_cfg(mf_module *m, const mf_site_info *site,
                             const char *g, size_t gl, const char *s, size_t sl,
                             mf_site_cfg **out, mf_error *err) {
    struct mf_site_cfg *c = calloc(1, sizeof(*c));
    (void)m; (void)site;
    if (!c) return MF_STATUS_ERR;
    if (parse_cfg(g, gl, s, sl, c, err) != MF_STATUS_OK) {
        free(c);
        return MF_STATUS_ERR;
    }
    *out = (mf_site_cfg *)c;
    return MF_STATUS_OK;
}
static void free_cfg(mf_module *m, mf_site_cfg *cfg) { (void)m; free(cfg); }

static mf_flow on_stream(mf_module *m, mf_site_cfg *cfgp, mf_request *req,
                         mf_stream_chunk *chunk) {
    struct mf_site_cfg *c = (struct mf_site_cfg *)cfgp;
    (void)m; (void)req;
    if (!c || !chunk || !chunk->data) return MF_FLOW_CONTINUE;
    if (chunk->flags & MF_STREAM_FLAG_FRAME) {
        /* Only data frames (continuation/text/binary). */
        if (chunk->opcode > 2 || !c->frame_from[0]) return MF_FLOW_CONTINUE;
        {
            size_t fl = strlen(c->frame_from), tl = strlen(c->frame_to);
            size_t n = 0, i;
            char *out;
            if (fl > chunk->len) return MF_FLOW_CONTINUE;
            for (i = 0; i < chunk->len; ) {
                if (i + fl <= chunk->len &&
                    !memcmp(chunk->data + i, c->frame_from, fl)) {
                    n += tl;
                    i += fl;
                } else {
                    n++;
                    i++;
                }
            }
            if (n == chunk->len &&
                !memmem(chunk->data, chunk->len, c->frame_from, fl))
                return MF_FLOW_CONTINUE;
            if (n > 8u * 1024u * 1024u) return MF_FLOW_ERROR;
            out = malloc(n ? n : 1);
            if (!out) return MF_FLOW_ERROR;
            {
                size_t oi = 0;
                i = 0;
                while (i < chunk->len) {
                    if (i + fl <= chunk->len &&
                        !memcmp(chunk->data + i, c->frame_from, fl)) {
                        memcpy(out + oi, c->frame_to, tl);
                        oi += tl;
                        i += fl;
                    } else {
                        out[oi++] = (char)chunk->data[i++];
                    }
                }
            }
            if (n <= chunk->cap) {
                memcpy(chunk->data, out, n);
                chunk->len = n;
            } else {
                /* Re-encoding path allows the host to copy a replacement
                 * pointer, but this fixture keeps its output in-place. */
                free(out);
                return MF_FLOW_ERROR;
            }
            free(out);
            return MF_FLOW_MODIFIED;
        }
    } else if (c->body_from[0]) {
        size_t fl = strlen(c->body_from), tl = strlen(c->body_to), i, changed = 0;
        if (fl == 0 || fl != tl) return MF_FLOW_CONTINUE;
        for (i = 0; i + fl <= chunk->len; i++) {
            if (!memcmp(chunk->data + i, c->body_from, fl)) {
                memcpy(chunk->data + i, c->body_to, tl);
                changed = 1;
            }
        }
        if (changed) return MF_FLOW_MODIFIED;
    }
    return MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    ModCtx *ctx = calloc(1, sizeof(*ctx));
    mf_filter_ops ops;
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "stream";
    ops.phases = MF_FILTER_PHASE_STREAM;
    ops.priority = 20;
    ops.compile = compile_cfg;
    ops.free_site_cfg = free_cfg;
    ops.on_stream = on_stream;
    if (host->register_filter((mf_module *)ctx, &ops, err) != MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) { free(m); }
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.test.stream", .name = "test_stream", .version = "1.0.0",
    .description = "test STREAM phase fixture module", .license = "MIT",
    .flags = 0, .init = mod_init, .shutdown = mod_shutdown, .configure = NULL
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
