/* Optional Vault KV secret provider module (ABI v1.13).
 *
 * Registers secret scheme `vault`: host->secret_resolve(m,
 * "vault:<path>#<field>", out, cap, &len) performs a synchronous Vault KV
 * read using the host blocking HTTP client. Intended for module config
 * compile/background/startup resolution (documented blocking); use HTTPS and
 * short timeouts in production.
 *
 * Config (global module block):
 *   address <http(s)://host:port>   required Vault base URL
 *   token <string>                  required X-Vault-Token value
 *   prefix <path>                   default "secret/data/" (KV v2 mount)
 *   timeout_ms <50..10000>          default 2000
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "../common/modcfg.h"

typedef struct {
    const mf_host_api *host;
    char address[512];
    char token[512];
    char prefix[256];
    int timeout_ms;
    int configured;
} VaultCtx;

static int vault_parse_json_string(const char *json, size_t len, const char *field,
                                   char *out, size_t cap) {
    char pat[128];
    size_t flen = strlen(field), i;
    const char *p = json, *end = json + len;
    if (!field[0] || flen >= sizeof(pat) - 4) return -1;
    snprintf(pat, sizeof(pat), "\"%s\"", field);
    while (p + flen + 2 < end) {
        const char *q = memchr(p, '"', (size_t)(end - p));
        if (!q) break;
        if ((size_t)(end - q) > flen + 1 && !memcmp(q, pat, flen + 2)) {
            const char *v = q + flen + 2;
            size_t o = 0;
            while (v < end && (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r')) v++;
            if (v >= end || *v != ':') { p = q + 1; continue; }
            v++;
            while (v < end && (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r')) v++;
            if (v >= end || *v != '"') { p = q + 1; continue; }
            v++;
            while (v < end && *v != '"') {
                char c = *v++;
                if (c == '\\' && v < end) {
                    char e = *v++;
                    if (e == 'n') c = '\n';
                    else if (e == 'r') c = '\r';
                    else if (e == 't') c = '\t';
                    else if (e == 'b') c = '\b';
                    else if (e == 'f') c = '\f';
                    else if (e == 'u' && v + 4 <= end) {
                        unsigned cp = 0;
                        int valid = 1;
                        for (i = 0; i < 4; i++) {
                            char h = v[i];
                            unsigned d;
                            if (h >= '0' && h <= '9') d = (unsigned)(h - '0');
                            else if (h >= 'a' && h <= 'f') d = (unsigned)(h - 'a' + 10);
                            else if (h >= 'A' && h <= 'F') d = (unsigned)(h - 'A' + 10);
                            else { valid = 0; break; }
                            cp = (cp << 4) | d;
                        }
                        v += 4;
                        c = (valid && cp < 0x80) ? (char)cp : (char)'?';
                    } else c = e;
                }
                if (o + 1 >= cap) return -1;
                out[o++] = c;
            }
            out[o] = 0;
            return 0;
        }
        p = q + 1;
    }
    return -1;
}

static int vault_path_ok(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n > 512) return 0;
    if (s[0] == '/' || strstr(s, "..") || strstr(s, "//")) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return 1;
}

static int vault_field_ok(const char *s) {
    size_t i, n = strlen(s);
    if (!n || n > 96) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) return 0;
    }
    return 1;
}

static mf_status vault_resolve(mf_module *m, const char *ref, char *out,
                               size_t cap, size_t *out_len, mf_error *err) {
    VaultCtx *ctx = (VaultCtx *)m;
    char pathpart[640], field[128];
    char url[1200], hdr[600];
    const char *hash;
    const char *hdrs[1];
    mf_http_response resp;
    mf_error herr;
    char *value = NULL;
    size_t plen, flen;
    if (out_len) *out_len = 0;
    if (!ctx || !ref || !out || cap < 2) return MF_STATUS_ERR;
    hash = strchr(ref, '#');
    if (hash) {
        plen = (size_t)(hash - ref);
        if (strlen(hash + 1) >= sizeof(field)) return MF_STATUS_ERR;
        snprintf(field, sizeof(field), "%s", hash + 1);
    } else {
        plen = strlen(ref);
        snprintf(field, sizeof(field), "value");
    }
    if (!plen || plen >= sizeof(pathpart)) goto fail;
    memcpy(pathpart, ref, plen);
    pathpart[plen] = 0;
    if (!vault_path_ok(pathpart) || !vault_field_ok(field)) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "vault: invalid secret reference");
        return MF_STATUS_ERR;
    }
    {
        size_t alen = strlen(ctx->address), pre = strlen(ctx->prefix);
        while (alen && ctx->address[alen - 1] == '/') alen--;
        while (pre && ctx->prefix[pre - 1] == '/') pre--;
        if (snprintf(url, sizeof(url), "%.*s/v1/%.*s%s%s", (int)alen,
                     ctx->address, (int)pre, ctx->prefix,
                     pre ? "/" : "", pathpart) >= (int)sizeof(url)) {
            if (err) snprintf(err->message, sizeof(err->message),
                              "vault: request URL too long");
            return MF_STATUS_ERR;
        }
    }
    snprintf(hdr, sizeof(hdr), "X-Vault-Token: %s", ctx->token);
    hdrs[0] = hdr;
    memset(&resp, 0, sizeof(resp));
    memset(&herr, 0, sizeof(herr));
    if (ctx->host->http_request("GET", url, hdrs, 1, NULL, 0,
                                (uint32_t)ctx->timeout_ms, &resp,
                                &herr) != MF_STATUS_OK) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "vault: request failed");
        return MF_STATUS_ERR;
    }
    if (resp.status != 200 || !resp.body || !resp.body_len) {
        int st = resp.status;
        ctx->host->http_response_free(&resp);
        if (err) snprintf(err->message, sizeof(err->message),
                          "vault: HTTP status %d", st);
        return MF_STATUS_ERR;
    }
    {
        size_t vlen = cap;
        value = malloc(cap);
        if (!value) {
            ctx->host->http_response_free(&resp);
            return MF_STATUS_ERR;
        }
        if (vault_parse_json_string((const char *)resp.body, resp.body_len,
                                    field, value, vlen) != 0) {
            ctx->host->http_response_free(&resp);
            free(value);
            if (err) snprintf(err->message, sizeof(err->message),
                              "vault: field not found in response");
            return MF_STATUS_ERR;
        }
        ctx->host->http_response_free(&resp);
        flen = strlen(value);
        memcpy(out, value, flen + 1);
        if (out_len) *out_len = flen;
        ctx->host->wipe(value, vlen);
        free(value);
        return MF_STATUS_OK;
    }
fail:
    if (err) snprintf(err->message, sizeof(err->message),
                      "vault: invalid secret reference");
    return MF_STATUS_ERR;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    VaultCtx *ctx = (VaultCtx *)m;
    ModCfg it;
    char line[1024];
    if (scope_index != UINT32_MAX) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "secret_vault: module block must be global");
        return MF_STATUS_ERR;
    }
    if (ctx->configured) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "secret_vault: duplicate module block");
        return MF_STATUS_ERR;
    }
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *a[4];
        int n = modcfg_split(line, a, 4);
        if (!n) continue;
        if (!strcmp(a[0], "address") && n == 2) {
            if (strncmp(a[1], "http://", 7) && strncmp(a[1], "https://", 8))
                goto bad;
            if (strlen(a[1]) >= sizeof(ctx->address)) goto bad;
            snprintf(ctx->address, sizeof(ctx->address), "%s", a[1]);
        } else if (!strcmp(a[0], "token") && n == 2) {
            if (!a[1][0] || strlen(a[1]) >= sizeof(ctx->token) ||
                strchr(a[1], '\r') || strchr(a[1], '\n'))
                goto bad;
            snprintf(ctx->token, sizeof(ctx->token), "%s", a[1]);
        } else if (!strcmp(a[0], "prefix") && n == 2) {
            if (strlen(a[1]) >= sizeof(ctx->prefix)) goto bad;
            snprintf(ctx->prefix, sizeof(ctx->prefix), "%s", a[1]);
        } else if (!strcmp(a[0], "timeout_ms") && n == 2) {
            char *end = NULL;
            long v = strtol(a[1], &end, 10);
            if (!end || *end || v < 50 || v > 10000) goto bad;
            ctx->timeout_ms = (int)v;
        } else {
            goto bad;
        }
    }
    if (!ctx->address[0] || !ctx->token[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "secret_vault: address and token are required");
        return MF_STATUS_ERR;
    }
    ctx->configured = 1;
    return MF_STATUS_OK;
bad:
    if (err) snprintf(err->message, sizeof(err->message),
                      "secret_vault: invalid config directive/value");
    return MF_STATUS_ERR;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out,
                          mf_error *err) {
    VaultCtx *ctx;
    mf_secret_provider_ops ops;
    if (!host || !host->register_secret_provider || !host->http_request ||
        !host->http_response_free || !host->wipe) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "secret_vault: host API too old (needs ABI v1.13)");
        return MF_STATUS_ERR;
    }
    ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return MF_STATUS_ERR;
    ctx->host = host;
    ctx->timeout_ms = 2000;
    snprintf(ctx->prefix, sizeof(ctx->prefix), "secret/data/");
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops);
    ops.version = 1;
    ops.name = "vault";
    ops.resolve = vault_resolve;
    if (host->register_secret_provider((mf_module *)ctx, &ops, err) !=
        MF_STATUS_OK) {
        free(ctx);
        return MF_STATUS_ERR;
    }
    *out = (mf_module *)ctx;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    VaultCtx *ctx = (VaultCtx *)m;
    if (!ctx) return;
    if (ctx->host && ctx->host->wipe) {
        ctx->host->wipe(ctx->token, sizeof(ctx->token));
        ctx->host->wipe(ctx->address, sizeof(ctx->address));
    }
    free(ctx);
}

static const mf_module_desc desc = {
    .size = sizeof(desc),
    .abi_major = MF_ABI_MAJOR,
    .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.secret_vault",
    .name = "secret_vault",
    .version = "1.0.0",
    .description = "Vault KV secret provider (vault:<path>#<field>)",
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
