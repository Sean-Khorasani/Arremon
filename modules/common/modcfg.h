/* Header-only config block helper shared by first-party modules (uses only
 * public module ABI headers + libc). */
#ifndef MINNOW_MODCFG_H
#define MINNOW_MODCFG_H
#include <stddef.h>
#include <string.h>

typedef struct { const char *p; size_t left; int line; } ModCfg;

static inline void modcfg_init(ModCfg *c, const char *p, size_t len) {
    c->p = p; c->left = len; c->line = 0;
}

/* Copy next non-empty, non-comment line (trimmed) into out. Returns 1 on a
 * line, 0 at end. */
static inline int modcfg_line(ModCfg *c, char *out, size_t cap) {
    while (c->p && c->left) {
        const char *startp = c->p;
        const char *nl = memchr(c->p, '\n', c->left);
        size_t len = nl ? (size_t)(nl - c->p) : c->left;
        size_t start = 0, end = len;
        if (nl) { c->left -= len + 1; c->p = nl + 1; }
        else { c->left = 0; c->p += len; }
        c->line++;
        while (start < end && (startp[start] == ' ' || startp[start] == '\t')) start++;
        while (end > start && (startp[end-1] == ' ' || startp[end-1] == '\t' || startp[end-1] == '\r')) end--;
        if (start >= end || startp[start] == '#') continue;
        if (len > cap - 1) len = cap - 1;
        {
            size_t n = end - start;
            if (n >= cap) n = cap - 1;
            if (n) memcpy(out, startp + start, n);
            out[n] = 0;
        }
        return 1;
    }
    return 0;
}

/* Split a line into tokens (in place). Double quotes group spaces and are
 * stripped; backslash escapes quote/backslash. At most max tokens. */
static inline int modcfg_split(char *line, char **argv, int max) {
    int n = 0;
    char *r = line;
    while (*r && n < max) {
        char *start, *w, *next;
        while (*r == ' ' || *r == '\t') r++;
        if (!*r) break;
        start = w = r;
        while (*r && *r != ' ' && *r != '\t') {
            if (*r == '"') {
                r++;
                while (*r && *r != '"') {
                    if (*r == '\\' && (r[1] == '"' || r[1] == '\\')) r++;
                    *w++ = *r++;
                }
                if (*r == '"') r++;
            } else if (*r == '\\' && (r[1] == '"' || r[1] == '\\')) {
                r++;
                *w++ = *r++;
            } else {
                *w++ = *r++;
            }
        }
        next = r;
        while (*next == ' ' || *next == '\t') next++;
        *w = 0;
        argv[n++] = start;
        r = next;
    }
    return n;
}
#endif
