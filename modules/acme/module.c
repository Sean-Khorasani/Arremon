/* ACME module: RFC 8555 HTTP-01 issuance in background threads + challenge
 * serving through a request filter. Certificates are picked up by Arremon's
 * certificate-mtime reload watcher. Supports one or more independent ACME
 * certificate jobs per config (each global `module acme { ... }` block is a
 * job) and optional external certificate keys through any generic crypto
 * provider (e.g. PKCS#11 HSM) via host->crypto_public_key/crypto_sign.
 *
 * Config:
 *   module acme {
 *     directory https://acme-v02.api.letsencrypt.org/directory
 *     domain example.com
 *     webroot /var/www/acme
 *     cert /etc/arremon/cert.pem
 *     key /etc/arremon/key.pem            # local key (OR key_provider below)
 *     key_provider pkcs11                # external provider name
 *     key_uri pkcs11:slot=1;id=01        # provider key URI (private key in HSM)
 *     key_alg EC-P256                    # EC-P256/EC-P384/ML-DSA-44/65/87
 *     account_key /etc/arremon/account.pem
 *     delay_ms 500
 *     insecure 0|1
 *     ca_file /path/ca.pem
 *     renew_interval_s 0                 # 0 = issue once; >0 repeat
 *   }
 */
#define _GNU_SOURCE
#include <arremon/module.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../common/modcfg.h"
#include "acme_client.h"

#define ACME_MAX_JOBS 8

typedef struct {
    int started;
    int stop;
    pthread_t thr;
    int insecure;
    int delay_ms;
    int renew_interval_s;
    char directory[768], domain[256], webroot[512], cert[512], key[512];
    char account_key[512], ca_file[512];
    char key_provider[64], key_uri[768], key_alg[64];
} AcmeJob;

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    AcmeJob jobs[ACME_MAX_JOBS];
    int njobs;
} Acme;

typedef struct {
    const mf_host_api *host;
    const char *provider;
    const char *uri;
} AcmeHsmKey;

static int acme_hsm_public_key(void *vctx, unsigned char *der, size_t *len,
                               size_t cap) {
    AcmeHsmKey *k = (AcmeHsmKey *)vctx;
    mf_error err;
    if (!k || !k->host || !k->host->crypto_public_key) return -1;
    memset(&err, 0, sizeof(err));
    if (k->host->crypto_public_key(k->provider, k->uri, der, len, cap, &err) != MF_STATUS_OK) {
        if (err.message[0])
            k->host->log(MF_LOGLEVEL_ERROR, err.message);
        else
            k->host->log(MF_LOGLEVEL_ERROR, "acme: crypto public_key failed");
        return -1;
    }
    return 0;
}

static int acme_hsm_sign(void *vctx, const char *alg, const unsigned char *data,
                         size_t dlen, unsigned char *sig, size_t *siglen,
                         size_t cap) {
    AcmeHsmKey *k = (AcmeHsmKey *)vctx;
    mf_error err;
    if (!k || !k->host || !k->host->crypto_sign) return -1;
    memset(&err, 0, sizeof(err));
    if (k->host->crypto_sign(k->provider, k->uri, alg, data, dlen, sig,
                             siglen, cap, &err) != MF_STATUS_OK) {
        if (err.message[0])
            k->host->log(MF_LOGLEVEL_ERROR, err.message);
        else
            k->host->log(MF_LOGLEVEL_ERROR, "acme: crypto sign failed");
        return -1;
    }
    return 0;
}

/* Each job stores a back-pointer to its module context via a wrapper. */
typedef struct {
    Acme *mod;
    int idx;
} AcmeThreadArg;

static void *acme_job_thread(void *varg) {
    AcmeThreadArg *ta = (AcmeThreadArg *)varg;
    Acme *a = ta->mod;
    AcmeJob *job = &a->jobs[ta->idx];
    struct timespec ts;
    free(ta);
    ts.tv_sec = job->delay_ms / 1000;
    ts.tv_nsec = (long)(job->delay_ms % 1000) * 1000000L;
    if (job->insecure) setenv("MF_ACME_INSECURE", "1", 1);
    else unsetenv("MF_ACME_INSECURE");
    if (job->ca_file[0]) setenv("MF_ACME_CA", job->ca_file, 1);
    else unsetenv("MF_ACME_CA");
    while (1) {
        int stop;
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&a->lock);
        stop = job->stop;
        pthread_mutex_unlock(&a->lock);
        if (stop) break;
        {
            char *av[6];
            int ac = 0, rc;
            AcmeKeyOps kops;
            AcmeHsmKey hk;
            const AcmeKeyOps *use_ops = NULL;
            av[ac++] = job->directory;
            av[ac++] = job->domain;
            av[ac++] = job->webroot;
            av[ac++] = job->cert;
            av[ac++] = job->key;
            if (job->account_key[0]) av[ac++] = job->account_key;
            if (job->key_provider[0] && job->key_uri[0] && job->key_alg[0]) {
                memset(&kops, 0, sizeof(kops));
                hk.host = a->host;
                hk.provider = job->key_provider;
                hk.uri = job->key_uri;
                kops.ctx = &hk;
                kops.alg = job->key_alg;
                kops.public_key = acme_hsm_public_key;
                kops.sign = acme_hsm_sign;
                use_ops = &kops;
            }
            rc = acme_issue_ex(ac, av, use_ops);
            if (rc == 0) {
                char msg[320];
                snprintf(msg, sizeof(msg), "acme: certificate issued for %s (%s)",
                         job->domain, job->cert);
                a->host->log(MF_LOGLEVEL_INFO, msg);
            } else {
                char msg[320];
                snprintf(msg, sizeof(msg), "acme: issuance failed for %s", job->domain);
                a->host->log(MF_LOGLEVEL_ERROR, msg);
            }
        }
        pthread_mutex_lock(&a->lock);
        stop = job->stop;
        pthread_mutex_unlock(&a->lock);
        if (stop || job->renew_interval_s <= 0) break;
        ts.tv_sec = job->renew_interval_s;
        ts.tv_nsec = 0;
    }
    return NULL;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    Acme *a = (Acme *)m;
    AcmeJob *job;
    ModCfg it;
    char line[1024];
    int idx;
    (void)scope_index;
    if (a->njobs >= ACME_MAX_JOBS) {
        if (err) snprintf(err->message, sizeof(err->message), "acme: too many module blocks (max %d)", ACME_MAX_JOBS);
        return MF_STATUS_ERR;
    }
    idx = a->njobs;
    job = &a->jobs[idx];
    memset(job, 0, sizeof(*job));
    job->delay_ms = 500;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *t[4]; int n = modcfg_split(line, t, 4);
        if (n < 2) continue;
        if (!strcmp(t[0], "directory")) snprintf(job->directory, sizeof(job->directory), "%s", t[1]);
        else if (!strcmp(t[0], "domain")) snprintf(job->domain, sizeof(job->domain), "%s", t[1]);
        else if (!strcmp(t[0], "webroot")) snprintf(job->webroot, sizeof(job->webroot), "%s", t[1]);
        else if (!strcmp(t[0], "cert")) snprintf(job->cert, sizeof(job->cert), "%s", t[1]);
        else if (!strcmp(t[0], "key")) snprintf(job->key, sizeof(job->key), "%s", t[1]);
        else if (!strcmp(t[0], "key_provider")) snprintf(job->key_provider, sizeof(job->key_provider), "%s", t[1]);
        else if (!strcmp(t[0], "key_uri")) snprintf(job->key_uri, sizeof(job->key_uri), "%s", t[1]);
        else if (!strcmp(t[0], "key_alg")) snprintf(job->key_alg, sizeof(job->key_alg), "%s", t[1]);
        else if (!strcmp(t[0], "account_key")) snprintf(job->account_key, sizeof(job->account_key), "%s", t[1]);
        else if (!strcmp(t[0], "ca_file")) snprintf(job->ca_file, sizeof(job->ca_file), "%s", t[1]);
        else if (!strcmp(t[0], "insecure")) job->insecure = atoi(t[1]);
        else if (!strcmp(t[0], "delay_ms")) job->delay_ms = atoi(t[1]);
        else if (!strcmp(t[0], "renew_interval_s")) job->renew_interval_s = atoi(t[1]);
        else {
            if (err) snprintf(err->message, sizeof(err->message), "acme: unknown directive %s", t[0]);
            return MF_STATUS_ERR;
        }
    }
    if (!job->directory[0] || !job->domain[0] || !job->webroot[0] || !job->cert[0]) {
        if (err) {
            err->code = -1;
            snprintf(err->message, sizeof(err->message),
                     "acme: module block requires directory, domain, webroot and cert");
        }
        return MF_STATUS_ERR;
    }
    if (job->key_provider[0] && (!job->key_uri[0] || !job->key_alg[0])) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "acme: key_provider requires key_uri and key_alg");
        return MF_STATUS_ERR;
    }
    if (job->key_provider[0] && job->key[0]) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "acme: use either key or key_provider/key_uri/key_alg, not both");
        return MF_STATUS_ERR;
    }
    if (!job->key[0] && !(job->key_provider[0] && job->key_uri[0] && job->key_alg[0])) {
        if (err) snprintf(err->message, sizeof(err->message),
                          "acme: module block requires key path or key_provider/key_uri/key_alg");
        return MF_STATUS_ERR;
    }
    a->njobs++;
    {
        AcmeThreadArg *ta = calloc(1, sizeof(*ta));
        if (!ta) { a->njobs--; return MF_STATUS_ERR; }
        ta->mod = a;
        ta->idx = idx;
        job->started = 1;
        if (pthread_create(&job->thr, NULL, acme_job_thread, ta) != 0) {
            free(ta);
            job->started = 0;
            a->njobs--;
            if (err) snprintf(err->message, sizeof(err->message), "acme: thread create failed");
            return MF_STATUS_ERR;
        }
    }
    return MF_STATUS_OK;
}

static mf_flow on_request(mf_module *m, mf_site_cfg *cfg, mf_request *req) {
    Acme *a = (Acme *)m;
    const char *path = a->host->req_path(req);
    const char *prefix = "/.well-known/acme-challenge/";
    char token[256], fp[900];
    int i;
    (void)cfg;
    if (strncmp(path, prefix, strlen(prefix)) != 0) return MF_FLOW_CONTINUE;
    snprintf(token, sizeof(token), "%s", path + strlen(prefix));
    if (!token[0] || strchr(token, '/') || strchr(token, '\\') || strstr(token, ".."))
        return MF_FLOW_CONTINUE;
    for (i = 0; i < a->njobs; i++) {
        FILE *f;
        char buf[16384];
        size_t n;
        if (!a->jobs[i].webroot[0]) continue;
        snprintf(fp, sizeof(fp), "%s/%s", a->jobs[i].webroot, token);
        f = fopen(fp, "rb");
        if (!f) continue;
        n = fread(buf, 1, sizeof(buf), f);
        fclose(f);
        a->host->req_respond(req, 200, "text/plain", buf, n);
        return MF_FLOW_DENY;
    }
    return MF_FLOW_CONTINUE;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Acme *a = calloc(1, sizeof(*a));
    mf_filter_ops ops;
    if (!a) return MF_STATUS_ERR;
    a->host = host;
    pthread_mutex_init(&a->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "acme";
    ops.phases = MF_FILTER_PHASE_REQUEST; ops.priority = -100;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)a, &ops, err) != MF_STATUS_OK) {
        pthread_mutex_destroy(&a->lock); free(a); return MF_STATUS_ERR;
    }
    *out = (mf_module *)a;
    return MF_STATUS_OK;
}

static void mod_shutdown(mf_module *m) {
    Acme *a = (Acme *)m;
    int i;
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    for (i = 0; i < a->njobs; i++) a->jobs[i].stop = 1;
    pthread_mutex_unlock(&a->lock);
    for (i = 0; i < a->njobs; i++)
        if (a->jobs[i].started) pthread_join(a->jobs[i].thr, NULL);
    pthread_mutex_destroy(&a->lock);
    free(a);
}

static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.arremon.acme", .name = "acme", .version = "1.1.0",
    .description = "ACME HTTP-01 certificate client (multi-job, HSM/external crypto-provider keys)",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown,
    .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
