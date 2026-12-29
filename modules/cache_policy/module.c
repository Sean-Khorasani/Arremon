/* Cache policy provider module (P6 ecosystem).
 *
 * Registers named response-cache policies for the global
 * `cache_policy <name>` directive:
 *   respect_headers  honor Cache-Control no-store/private/no-cache/max-age,
 *                    Set-Cookie and Vary: *; cap TTL by site proxy_cache TTL
 *   no_set_cookie    cache responses unless they set cookies or Vary: *
 *
 * Config: module cache_policy {
 *           }   (no directives; global-only)
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

typedef struct { const mf_host_api *host; } Ctx;

static int ascii_ieq(const char *p, size_t n, const char *lit) {
    size_t ln = strlen(lit), i;
    if (n != ln) return 0;
    for (i = 0; i < n; i++)
        if (tolower((unsigned char)p[i]) != tolower((unsigned char)lit[i]))
            return 0;
    return 1;
}

static int header_has_star_token(const char *v, size_t n) {
    size_t i = 0;
    while (i < n) {
        size_t s, e;
        while (i < n && (v[i] == ' ' || v[i] == '\t' || v[i] == ',')) i++;
        s = i;
        while (i < n && v[i] != ',') i++;
        e = i;
        while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t')) e--;
        if (e > s && e - s == 1 && v[s] == '*') return 1;
    }
    return 0;
}

/* Parse Cache-Control tokens. Returns 0 if cacheable, 1 if forbidden;
 * max_age_out is set to 0 when absent, or the smallest max-age/s-maxage. */
static int parse_cache_control(const char *v, size_t n, uint32_t *max_age_out) {
    size_t i = 0;
    uint32_t min_age = 0;
    while (i < n) {
        size_t s, e;
        while (i < n && (v[i] == ' ' || v[i] == '\t' || v[i] == ',')) i++;
        s = i;
        while (i < n && v[i] != ',') i++;
        e = i;
        while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t')) e--;
        if (e <= s) continue;
        if (ascii_ieq(v + s, e - s, "no-store") ||
            ascii_ieq(v + s, e - s, "no-cache") ||
            ascii_ieq(v + s, e - s, "private") ||
            (e - s >= 8 && ascii_ieq(v + s, 8, "private=")) ||
            (e - s >= 8 && ascii_ieq(v + s, 8, "no-cache")))
            return 1;
        if ((e - s >= 8 && ascii_ieq(v + s, 8, "max-age=")) ||
            (e - s >= 9 && ascii_ieq(v + s, 9, "s-maxage="))) {
            size_t off = ascii_ieq(v + s, 8, "max-age=") ? 8 : 9;
            size_t j = s + off;
            uint64_t val = 0;
            int digits = 0;
            if (j < e && v[j] == '"') j++;
            while (j < e && v[j] >= '0' && v[j] <= '9') {
                digits = 1;
                if (val < 100000000ull) val = val * 10u + (uint64_t)(v[j] - '0');
                j++;
            }
            if (!digits) continue;
            if (val == 0) return 1;
            if (val > 86400u) val = 86400u;
            if (!min_age || (uint32_t)val < min_age)
                min_age = (uint32_t)val;
        }
    }
    *max_age_out = min_age;
    return 0;
}

static int decide_common(const mf_cache_policy_response *resp,
                         mf_cache_decision *out, int respect_headers) {
    const char *p, *end;
    const char *line;
    int first_line = 1;
    uint32_t max_age = 0;
    if (!resp || !resp->head || !resp->head_len || !out) return -1;
    if (resp->status != 200) {
        out->cacheable = 0;
        out->ttl_sec = 0;
        return 0;
    }
    p = (const char *)resp->head;
    end = p + resp->head_len;
    line = p;
    while (line < end) {
        const char *nl = memchr(line, '\n', (size_t)(end - line));
        const char *le = nl ? nl : end;
        const char *colon;
        if (le > line && le[-1] == '\r') le--;
        if (first_line) {
            first_line = 0;
        } else if (le > line) {
            colon = memchr(line, ':', (size_t)(le - line));
            if (colon) {
                const char *name = line;
                size_t nlen = (size_t)(colon - line);
                const char *val = colon + 1;
                size_t vlen = (size_t)(le - val);
                while (nlen && (name[nlen - 1] == ' ' || name[nlen - 1] == '\t'))
                    nlen--;
                while (vlen && (*val == ' ' || *val == '\t')) { val++; vlen--; }
                while (vlen && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t'))
                    vlen--;
                if (ascii_ieq(name, nlen, "set-cookie")) {
                    out->cacheable = 0;
                    out->ttl_sec = 0;
                    return 0;
                }
                if (ascii_ieq(name, nlen, "vary") &&
                    header_has_star_token(val, vlen)) {
                    out->cacheable = 0;
                    out->ttl_sec = 0;
                    return 0;
                }
                if (respect_headers) {
                    if (ascii_ieq(name, nlen, "cache-control")) {
                        if (parse_cache_control(val, vlen, &max_age)) {
                            out->cacheable = 0;
                            out->ttl_sec = 0;
                            return 0;
                        }
                    } else if (ascii_ieq(name, nlen, "pragma") &&
                               vlen >= 8 &&
                               ascii_ieq(val, 8, "no-cache")) {
                        out->cacheable = 0;
                        out->ttl_sec = 0;
                        return 0;
                    }
                }
            }
        }
        if (!nl) break;
        line = nl + 1;
    }
    out->cacheable = 1;
    if (respect_headers && max_age) {
        uint32_t def = resp->default_ttl;
        if (def && max_age > def) max_age = def;
        out->ttl_sec = (def && max_age == def) ? 0 : max_age;
    } else {
        out->ttl_sec = 0;
    }
    return 0;
}

static int decide_respect_headers(mf_module *m,
                                  const mf_cache_policy_request *req,
                                  const mf_cache_policy_response *resp,
                                  mf_cache_decision *out) {
    (void)m;
    (void)req;
    return decide_common(resp, out, 1);
}

static int decide_no_set_cookie(mf_module *m,
                                const mf_cache_policy_request *req,
                                const mf_cache_policy_response *resp,
                                mf_cache_decision *out) {
    (void)m;
    (void)req;
    return decide_common(resp, out, 0);
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    ModCfg it;
    char line[512];
    (void)m;
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_policy: module block must be global");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_policy: unknown directive '%s'", a[0]);
        return MF_STATUS_ERR;
    }
    return MF_STATUS_OK;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    Ctx *ctx;
    mf_cache_policy_ops rh, nsc;
    if (!host || !host->register_cache_policy) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "cache_policy: host API too old (needs ABI v1.10)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    memset(&rh, 0, sizeof(rh));
    memset(&nsc, 0, sizeof(nsc));
    rh.size = sizeof(rh);
    rh.version = 1;
    rh.name = "respect_headers";
    rh.decide = decide_respect_headers;
    nsc.size = sizeof(nsc);
    nsc.version = 1;
    nsc.name = "no_set_cookie";
    nsc.decide = decide_no_set_cookie;
    if (host->register_cache_policy((mf_module *)ctx, &rh, err) !=
            MF_STATUS_OK ||
        host->register_cache_policy((mf_module *)ctx, &nsc, err) !=
            MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) { free(m); }

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.cache_policy",
    .name = "cache_policy",
    .version = "1.0.0",
    .description = "response cache policies (respect Cache-Control/Set-Cookie/Vary)",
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
