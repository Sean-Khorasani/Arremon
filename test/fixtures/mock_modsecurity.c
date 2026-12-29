/* Minimal mock libmodsecurity3 shared library used by module_probe tests to
 * exercise the optional dlopen bridge without installing the real library.
 *
 * Behavior: scans loaded rules for `@contains <needle>` occurrences and sets
 * a disruptive 403 intervention when any needle appears in the request URI,
 * request headers, request body or response body. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct ModSecurity_t { int dummy; } ModSecurity;
typedef struct Rules_t { char data[8192]; } RulesSet;
typedef struct Transaction_t {
    ModSecurity *ms;
    RulesSet *rules;
    char uri[1024];
    char method[64];
    char headers[8192];
    char reqbody[8192];
    char respbody[8192];
    int status;
} Transaction;

typedef struct {
    int status;
    int pause;
    char *url;
    char *log;
    int disruptive;
} ModSecurityIntervention;

static void copy_bounded(char *dst, size_t cap, const char *src) {
    size_t n;
    if (!cap) return;
    if (!src) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    if (n) memcpy(dst, src, n);
    dst[n] = 0;
}

static void append_bounded(char *dst, size_t cap, const unsigned char *src,
                           size_t len) {
    size_t cur = strlen(dst);
    if (cur + len >= cap) len = cap - cur - 1;
    if (len) memcpy(dst + cur, src, len);
    dst[cur + len] = 0;
}

ModSecurity *msc_init(void) {
    return calloc(1, sizeof(ModSecurity));
}

void msc_cleanup(ModSecurity *ms) { free(ms); }

void msc_set_connector_info(ModSecurity *ms, const char *info) {
    (void)ms; (void)info;
}

RulesSet *msc_create_rules_set(void) {
    return calloc(1, sizeof(RulesSet));
}

int msc_rules_add(RulesSet *rules, const char *plain, const char **error) {
    FILE *f;
    (void)error;
    if (!rules || !plain) return -1;
    strncat(rules->data, plain, sizeof(rules->data) - strlen(rules->data) - 1);
    f = NULL;
    (void)f;
    return 1;
}

int msc_rules_add_file(RulesSet *rules, const char *file, const char **error) {
    FILE *f;
    size_t n;
    if (!rules || !file) return -1;
    f = fopen(file, "rb");
    if (!f) {
        if (error) *error = "mock-modsecurity: cannot open rules file";
        return -1;
    }
    n = fread(rules->data, 1, sizeof(rules->data) - 1, f);
    rules->data[n] = 0;
    fclose(f);
    return 1;
}

void msc_rules_error_cleanup(const char *error) { (void)error; }

int msc_rules_cleanup(RulesSet *rules) {
    free(rules);
    return 0;
}

Transaction *msc_new_transaction(ModSecurity *ms, RulesSet *rules,
                                 void *log_cb_data) {
    Transaction *tx;
    (void)log_cb_data;
    tx = calloc(1, sizeof(*tx));
    if (!tx) return NULL;
    tx->ms = ms;
    tx->rules = rules;
    tx->status = 200;
    return tx;
}

int msc_process_connection(Transaction *tx, const char *client, int cport,
                           const char *server, int sport) {
    (void)tx; (void)client; (void)cport; (void)server; (void)sport;
    return 1;
}

int msc_process_uri(Transaction *tx, const char *uri, const char *protocol,
                    const char *http_version) {
    if (!tx) return 0;
    copy_bounded(tx->uri, sizeof(tx->uri), uri);
    copy_bounded(tx->method, sizeof(tx->method), protocol);
    (void)http_version;
    return 1;
}

int msc_add_n_request_header(Transaction *tx, const unsigned char *key,
                             size_t len_key, const unsigned char *value,
                             size_t len_value) {
    if (!tx) return 0;
    append_bounded(tx->headers, sizeof(tx->headers), key, len_key);
    append_bounded(tx->headers, sizeof(tx->headers),
                   (const unsigned char *)": ", 2);
    append_bounded(tx->headers, sizeof(tx->headers), value, len_value);
    append_bounded(tx->headers, sizeof(tx->headers),
                   (const unsigned char *)"\n", 1);
    return 1;
}

int msc_add_request_header(Transaction *tx, const unsigned char *key,
                           const unsigned char *value) {
    return msc_add_n_request_header(tx, key, key ? strlen((const char *)key) : 0,
                                    value, value ? strlen((const char *)value) : 0);
}

int msc_process_request_headers(Transaction *tx) {
    return tx ? 1 : 0;
}

int msc_append_request_body(Transaction *tx, const unsigned char *body,
                            size_t size) {
    if (!tx) return 0;
    append_bounded(tx->reqbody, sizeof(tx->reqbody), body, size);
    return 1;
}

int msc_process_request_body(Transaction *tx) {
    return tx ? 1 : 0;
}

int msc_process_response_headers(Transaction *tx, int code,
                                 const char *protocol) {
    (void)protocol;
    if (!tx) return 0;
    tx->status = code;
    return 1;
}

int msc_add_n_response_header(Transaction *tx, const unsigned char *key,
                              size_t len_key, const unsigned char *value,
                              size_t len_value) {
    (void)tx; (void)key; (void)len_key; (void)value; (void)len_value;
    return 1;
}

int msc_add_response_header(Transaction *tx, const unsigned char *key,
                            const unsigned char *value) {
    return msc_add_n_response_header(tx, key, key ? strlen((const char *)key) : 0,
                                     value, value ? strlen((const char *)value) : 0);
}

int msc_append_response_body(Transaction *tx, const unsigned char *body,
                             size_t size) {
    if (!tx) return 0;
    append_bounded(tx->respbody, sizeof(tx->respbody), body, size);
    return 1;
}

int msc_process_response_body(Transaction *tx) {
    return tx ? 1 : 0;
}

static int mock_match(Transaction *tx) {
    const char *p;
    if (!tx || !tx->rules) return 0;
    p = tx->rules->data;
    while ((p = strstr(p, "@contains ")) != NULL) {
        char needle[128];
        size_t n = 0;
        p += 10;
        while (*p && *p != '"' && *p != ' ' && *p != '\r' && *p != '\n' &&
               n + 1 < sizeof(needle))
            needle[n++] = *p++;
        needle[n] = 0;
        if (n &&
            (strstr(tx->uri, needle) || strstr(tx->headers, needle) ||
             strstr(tx->reqbody, needle) || strstr(tx->respbody, needle)))
            return 1;
    }
    return 0;
}

int msc_intervention(Transaction *tx, ModSecurityIntervention *it) {
    if (!it) return 0;
    if (mock_match(tx)) {
        it->status = 403;
        it->pause = 1;
        it->url = NULL;
        it->log = strdup("mock-modsecurity: rule matched");
        it->disruptive = 1;
        return 1;
    }
    it->status = 200;
    it->pause = 0;
    it->url = NULL;
    it->log = NULL;
    it->disruptive = 0;
    return 0;
}

void msc_intervention_cleanup(ModSecurityIntervention *it) {
    if (!it) return;
    free(it->url);
    free(it->log);
    it->url = NULL;
    it->log = NULL;
}

int msc_process_logging(Transaction *tx) { return tx ? 1 : 0; }

void msc_transaction_cleanup(Transaction *tx) { free(tx); }
