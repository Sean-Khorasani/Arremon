#ifndef MF_AUDIT_H
#define MF_AUDIT_H

#include <stddef.h>

/* Hash-chained JSONL audit log (global `audit_log <path>`).
 *
 * Every record is appended atomically under an exclusive file lock with a
 * monotonic `seq`, `prev_hash` (the previous record's hash, empty for the
 * first) and `hash` = SHA-256(prev_hash || record_without_hash). Module audit
 * events (ABI audit_event) and core control-plane events share the same chain.
 *
 * Core events (kind="core", module="arremon") are only emitted when the
 * global `core_audit 1` directive is enabled, so module-only audit_log
 * consumers keep seeing only module events unless they opt in. */

/* Update the thread-safe snapshot of audit settings. Called after initial
 * config load and whenever a config reload commits (audit_log path and the
 * core_audit flag can change). */
void mf_audit_configure(const char *path, int core_audit);

/* Append one record. kind/module/event are required non-empty strings;
 * detail/client_ip/method/path may be NULL. Returns 0 on success (including
 * when audit_log is unset), -1 on I/O or framing error. */
int mf_audit_write(const char *kind, const char *module, const char *event,
                   const char *detail, const char *client_ip,
                   const char *method, const char *path);

/* Record a core control-plane event (kind="core", module="arremon") when
 * core_audit is enabled. Returns 0 when disabled or written, -1 on error. */
int mf_audit_core(const char *event, const char *detail);

/* 1 when core audit events are configured (core_audit 1 + audit_log path). */
int mf_audit_core_enabled(void);

/* Like mf_audit_core() but attaches optional request context (client IP,
 * method, path), used for core auth/TLS security events. */
int mf_audit_core_ex(const char *event, const char *detail,
                     const char *client_ip, const char *method,
                     const char *path);

#endif /* MF_AUDIT_H */
