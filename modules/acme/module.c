/* ACME module: full HTTP-01 issuance in the background + challenge serving
 * through an early request filter. The certificate/key files it writes are
 * picked up by Minnow's existing certificate-mtime reload watcher.
 *
 * Config:
 *   module acme {
 *     directory https://acme-v02.api.letsencrypt.org/directory
 *     domain example.com
 *     webroot /var/www/acme
 *     cert /etc/minnow/cert.pem
 *     key /etc/minnow/key.pem
 *     account_key /etc/minnow/account.pem   # optional
 *     delay_ms 500                          # wait for server to start
 *     insecure 0|1                          # optional test ACME TLS
 *     ca_file /path/ca.pem                  # optional
 *     renew_interval_s 0                    # 0 = issue once; >0 loop
 *   }
 */
#define _GNU_SOURCE
#include <minnow/module.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "../common/modcfg.h"
#include "acme_client.h"

typedef struct {
    const mf_host_api *host;
    pthread_mutex_t lock;
    pthread_t thr;
    int started, stop;
    int insecure;
    int delay_ms;
    int renew_interval_s;
    char directory[768], domain[256], webroot[512], cert[512], key[512];
    char account_key[512], ca_file[512];
} Acme;

typedef struct {
    Acme *a;
    char directory[768], domain[256], webroot[512], cert[512], key[512];
    char account[512], ca_file[512];
    int insecure;
} AcmeJob;

static void *acme_thread(void *arg) {
    AcmeJob *job = (AcmeJob *)arg;
    Acme *a = job->a;
    struct timespec ts = { job->a->delay_ms / 1000, (long)(job->a->delay_ms % 1000) * 1000000L };
    if (job->insecure) setenv("MF_ACME_INSECURE", "1", 1);
    if (job->ca_file[0]) setenv("MF_ACME_CA", job->ca_file, 1);
    while (1) {
        int stop;
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&a->lock);
        stop = a->stop;
        pthread_mutex_unlock(&a->lock);
        if (stop) break;
        {
            char *av[6];
            int ac = 0;
            av[ac++] = job->directory;
            av[ac++] = job->domain;
            av[ac++] = job->webroot;
            av[ac++] = job->cert;
            av[ac++] = job->key;
            if (job->account[0]) av[ac++] = job->account;
            if (acme_issue_main(ac, av) == 0)
                a->host->log(MF_LOGLEVEL_INFO, "acme: certificate issued");
            else
                a->host->log(MF_LOGLEVEL_ERROR, "acme: issuance failed");
        }
        pthread_mutex_lock(&a->lock);
        stop = a->stop;
        pthread_mutex_unlock(&a->lock);
        if (stop || a->renew_interval_s <= 0) break;
        ts.tv_sec = a->renew_interval_s;
        ts.tv_nsec = 0;
    }
    free(job);
    return NULL;
}

static mf_status mod_configure(mf_module *m, uint32_t scope_index,
                               const char *text, size_t len, mf_error *err) {
    Acme *a = (Acme *)m;
    ModCfg it; char line[1024];
    (void)scope_index;
    modcfg_init(&it, text, len);
    while (modcfg_line(&it, line, sizeof(line))) {
        char *t[4]; int n = modcfg_split(line, t, 4);
        if (n < 2) continue;
        if (!strcmp(t[0], "directory")) snprintf(a->directory, sizeof(a->directory), "%s", t[1]);
        else if (!strcmp(t[0], "domain")) snprintf(a->domain, sizeof(a->domain), "%s", t[1]);
        else if (!strcmp(t[0], "webroot")) snprintf(a->webroot, sizeof(a->webroot), "%s", t[1]);
        else if (!strcmp(t[0], "cert")) snprintf(a->cert, sizeof(a->cert), "%s", t[1]);
        else if (!strcmp(t[0], "key")) snprintf(a->key, sizeof(a->key), "%s", t[1]);
        else if (!strcmp(t[0], "account_key")) snprintf(a->account_key, sizeof(a->account_key), "%s", t[1]);
        else if (!strcmp(t[0], "ca_file")) snprintf(a->ca_file, sizeof(a->ca_file), "%s", t[1]);
        else if (!strcmp(t[0], "insecure")) a->insecure = atoi(t[1]);
        else if (!strcmp(t[0], "delay_ms")) a->delay_ms = atoi(t[1]);
        else if (!strcmp(t[0], "renew_interval_s")) a->renew_interval_s = atoi(t[1]);
        else { if (err) snprintf(err->message, sizeof(err->message), "acme: unknown directive %s", t[0]); return MF_STATUS_ERR; }
    }
    if (!a->started && a->directory[0] && a->domain[0] && a->webroot[0] && a->cert[0] && a->key[0]) {
        AcmeJob *job = calloc(1, sizeof(*job));
        if (!job) return MF_STATUS_ERR;
        job->a = a;
        snprintf(job->directory, sizeof(job->directory), "%s", a->directory);
        snprintf(job->domain, sizeof(job->domain), "%s", a->domain);
        snprintf(job->webroot, sizeof(job->webroot), "%s", a->webroot);
        snprintf(job->cert, sizeof(job->cert), "%s", a->cert);
        snprintf(job->key, sizeof(job->key), "%s", a->key);
        snprintf(job->account, sizeof(job->account), "%s", a->account_key);
        snprintf(job->ca_file, sizeof(job->ca_file), "%s", a->ca_file);
        job->insecure = a->insecure;
        a->started = 1;
        if (pthread_create(&a->thr, NULL, acme_thread, job) != 0) {
            free(job); a->started = 0;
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
    FILE *f;
    char buf[16384];
    size_t n;
    (void)cfg;
    if (strncmp(path, prefix, strlen(prefix)) != 0) return MF_FLOW_CONTINUE;
    snprintf(token, sizeof(token), "%s", path + strlen(prefix));
    if (!token[0] || strchr(token, '/') || strchr(token, '\\') || strstr(token, ".."))
        return MF_FLOW_CONTINUE;
    if (!a->webroot[0]) return MF_FLOW_CONTINUE;
    snprintf(fp, sizeof(fp), "%s/%s", a->webroot, token);
    f = fopen(fp, "rb");
    if (!f) return MF_FLOW_CONTINUE;
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    a->host->req_respond(req, 200, "text/plain", buf, n);
    return MF_FLOW_DENY;
}

static mf_status mod_init(const mf_host_api *host, mf_module **out, mf_error *err) {
    Acme *a = calloc(1, sizeof(*a));
    mf_filter_ops ops;
    if (!a) return MF_STATUS_ERR;
    a->host = host;
    a->delay_ms = 500;
    pthread_mutex_init(&a->lock, NULL);
    memset(&ops, 0, sizeof(ops));
    ops.size = sizeof(ops); ops.version = 1; ops.name = "acme";
    ops.phases = MF_FILTER_PHASE_REQUEST; ops.priority = -100;
    ops.on_request = on_request;
    if (host->register_filter((mf_module *)a, &ops, err) != MF_STATUS_OK) { free(a); return MF_STATUS_ERR; }
    *out = (mf_module *)a;
    return MF_STATUS_OK;
}
static void mod_shutdown(mf_module *m) {
    Acme *a = (Acme *)m;
    if (!a) return;
    pthread_mutex_lock(&a->lock);
    a->stop = 1;
    pthread_mutex_unlock(&a->lock);
    if (a->started) pthread_join(a->thr, NULL);
    pthread_mutex_destroy(&a->lock);
    free(a);
}
static const mf_module_desc desc = {
    .size = sizeof(desc), .abi_major = MF_ABI_MAJOR, .abi_minor = MF_ABI_MINOR,
    .id = "org.minnow.acme", .name = "acme", .version = "1.0.0",
    .description = "ACME HTTP-01 certificate client and challenge responder",
    .license = "Apache-2.0", .init = mod_init, .shutdown = mod_shutdown,
    .configure = mod_configure
};
MF_EXPORT const mf_module_desc *mf_module_entry_v1(uint32_t hmaj, uint32_t hmin) {
    if (hmaj != MF_ABI_MAJOR || hmin > MF_ABI_MINOR) return NULL;
    return &desc;
}
